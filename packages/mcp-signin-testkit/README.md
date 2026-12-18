# @zanoo/mcp-signin-testkit

Tests for MCP sign-in (OAuth 2.1) servers.

- **`mcp-signin-check`** is a black-box checker. Point it at any authorization server and MCP resource over HTTP (built with `@zanoo/mcp-signin` or not), and it reports the mistakes that break ChatGPT/Claude sign-in or open security holes.
- **`runStoreConformance`** is a test suite that any custom `Store` for `@zanoo/mcp-signin` must pass.

## Check a server from the command line

```sh
npx -p @zanoo/mcp-signin-testkit mcp-signin-check https://example.com/oauth \
  --resource https://example.com/mcp \
  --client-id my-test-client \
  --redirect-uri http://127.0.0.1:53682/callback
```

```
MCP sign-in check · https://example.com/oauth · resource https://example.com/mcp

── authorize ───────────────────────────────────────────────────
FAIL  Refuses a redirect_uri with a longer path
      Redirected to http://127.0.0.1:53682/callbackx?code=…
      fix: Compare redirect_uri to the registered URIs by exact string match. (RFC 9700 §4.1.3; OAuth 2.1 §2.3.1)
...
48 passed · 1 failed · 3 warnings · 1 skipped
```

The command exits with `1` if any check fails, `0` if none fail, and `2` for usage errors. Add `--json` to get the report as JSON.

| Option                  | Meaning                                                                                                    |
| ----------------------- | ---------------------------------------------------------------------------------------------------------- |
| `--resource <url>`      | The MCP server URL, exactly as users enter it (required)                                                   |
| `--client-id <id>`      | A client that can sign in. Without one, the checker registers a client through DCR if the server offers it |
| `--client-secret <s>`   | The secret for a confidential client, sent with HTTP Basic                                                 |
| `--redirect-uri <uri>`  | The client's registered redirect URI (default `http://127.0.0.1:53682/callback`)                           |
| `--scope <scopes>`      | The scopes to ask for                                                                                      |
| `--resource-b <url>`    | A second resource on the same issuer. A token issued for `--resource` must be refused there                |
| `--login-script <path>` | An ESM module that finishes the login (see below)                                                          |
| `--dcr`                 | Run the registration checks even if the metadata does not list a registration endpoint                     |
| `--slow`                | Include the checks that wait, such as code expiry (about 65 s)                                             |
| `--timeout <ms>`        | The time limit for each request (default 10000)                                                            |

### Signing in

Many checks need a real authorization code, so the checker has to get through the server's login. You can do this in two ways:

1. **Auto-approve.** A test deployment answers `/authorize` with a 302 straight to the redirect URI with a code. With `@zanoo/mcp-signin`, this is `testing: { autoApprove: { subject: "tester" } }`. That option is refused when `NODE_ENV=production`.
2. **A login script.** Pass `--login-script ./login.mjs`:

   ```js
   // login.mjs: drive your login page, then return the final redirect URL
   export default async ({ authorizeUrl, redirectUri }) => {
     // e.g. use Playwright to open authorizeUrl, sign in, approve,
     // and return the URL the browser lands on (starting with redirectUri)
     return "http://127.0.0.1:53682/callback?code=…&state=…&iss=…";
   };
   ```

If neither works, the checker skips the checks that need a login and says why. It still runs the metadata, redirect, PKCE, CIMD and CORS checks.

**Run the checker against a test or staging deployment.** It signs in several times, reuses codes on purpose (which revokes those grants) and registers clients when DCR is on. One run makes a few dozen authorize requests, so the server's rate limits must allow that.

## Check a server from code

```ts
import { checkServer, formatReport } from "@zanoo/mcp-signin-testkit";

const report = await checkServer({
  issuer: "http://127.0.0.1:3000/oauth",
  resource: "http://127.0.0.1:3000/mcp",
  clientId: "test-client",
  login: async ({ authorizeUrl }) => {
    /* … */ return finalUrl;
  }, // optional
});
console.log(formatReport(report));
expect(report.results.filter((r) => r.status === "fail")).toEqual([]);
```

Each result is `{ id, area, title, status: "pass" | "fail" | "warn" | "skip", detail, rfc?, fix? }`.

## What it checks

| Area      | Checks                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| --------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Metadata  | RFC 8414 discovery (path insertion, then fallbacks); `issuer` matches exactly; required endpoints; `response_types` includes `code`; S256 advertised (`plain` listed too: warn); CIMD usable, meaning `client_id_metadata_document_supported` plus `none` auth (warn); `authorization_response_iss_parameter_supported` (warn); refresh grant (warn)                                                                                                                                                              |
| Resource  | RFC 9728 metadata at the path-inserted URL; `resource` exactly equals the URL; the issuer is listed first in `authorization_servers`; no `offline_access` scope (warn); a request without a token gets 401 with `WWW-Authenticate: Bearer resource_metadata="…"`                                                                                                                                                                                                                                                  |
| Authorize | A wrong `redirect_uri` is never redirected to. The checker tries suffix, sub-path, extra query, fragment, look-alike host, userinfo and other scheme variants. A loopback redirect on another port is accepted (RFC 8252), and a non-loopback redirect on another port is refused. Missing, `plain` or malformed PKCE gets an error redirect with `state` and `iss`. An unknown `resource` gets `invalid_target`, and an unknown scope gets `invalid_scope` (warn). `iss` and `state` are on the success redirect |
| CIMD      | URL client IDs that point at loopback, private, link-local or cloud metadata addresses, `localhost`, `http:`, a fragment or userinfo are refused without a redirect, and quickly                                                                                                                                                                                                                                                                                                                                  |
| Token     | Code exchange works; responses have `Cache-Control: no-store`; JSON bodies are refused (form only); a wrong `code_verifier`, `redirect_uri` or `resource` is refused; a code works only once; reusing a code revokes the tokens issued from it; codes expire (with `--slow`)                                                                                                                                                                                                                                      |
| Refresh   | Refresh tokens rotate; an immediate retry gets the same successor or `invalid_grant` (the report says which); an old token is refused once its successor has been used; reusing an old token revokes the whole family                                                                                                                                                                                                                                                                                             |
| Audience  | The token works at its own resource and gets 401 at `--resource-b`                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| CORS      | The token, metadata and JWKS endpoints allow browser clients; `/authorize` does not send `Access-Control-Allow-Origin`                                                                                                                                                                                                                                                                                                                                                                                            |
| DCR       | `javascript:` and non-loopback `http:` redirect URIs are refused, and a valid registration works                                                                                                                                                                                                                                                                                                                                                                                                                  |

## Store conformance

```ts
import { describe, it, expect } from "vitest";
import { runStoreConformance } from "@zanoo/mcp-signin-testkit";

runStoreConformance("my store", () => myStore(), { describe, it, expect });
```

The most important tests are the atomic ones. In each, 50 callers race to consume the same code or refresh token, and exactly one may win. A store that fails them lets a stolen code or refresh token be used twice.

## License

MIT
