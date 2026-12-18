# Test kit

```sh
npx @zanoo/mcp-signin-testkit https://api.example.com/oauth \
  --resource https://mcp.example.com/mcp \
  --client-id <a public test client> --redirect-uri http://127.0.0.1:3000/callback
```

It checks any MCP sign-in server, not only ones built with this kit. That covers metadata, redirect checks, PKCE, `iss`, code reuse, refresh rotation and reuse, audience, CORS and client-document SSRF probes. Each finding comes with the RFC and a fix hint. The exit code is 1 if anything fails; add `--json` for machine-readable output.

**Login during the check.** The test-kit needs to finish a sign-in:

- **Servers built with this kit:** set `testing.autoApprove` in a **test** environment.
- **Other servers:** pass `--login-script ./login.mjs`, a module that drives your login (for example with Playwright) and returns the final redirect URL.

CI also runs the official `@modelcontextprotocol/conformance authorization` suite against the example server.
