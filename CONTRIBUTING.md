# Contributing

Thanks for helping. A few things make reviews quick.

## Before you start

- **For anything bigger than a small fix, open an issue first** to agree on the approach. The kit deliberately does a small number of things (see "Not in v1" in the README).
- **Security problems go to SECURITY.md**, not a public issue or pull request.

## Set up

```sh
pnpm install
pnpm test           # all packages
pnpm typecheck
pnpm lint
pnpm threats:check  # every THREATS.md rule has a test
```

Node 20.19+ is needed to use the packages. Development needs Node 22.12+.

## Rules for changes

1. **Tests come with the change.** If it touches a rule in THREATS.md, tag the test with the rule's id (e.g. `[T-REF-3]`). If it adds a new rule, add a row.
2. **Don't add runtime dependencies to `@zanoo/mcp-signin`.** It depends on `jose` only.
3. **Never log or emit a secret** (token, code, verifier, client secret, raw IP).
4. **Add a changeset** for anything that changes a published package: `pnpm changeset`.
5. **Updating a host preset** (ChatGPT, Claude, …) needs a link to the live document or docs, and the date you checked.

## Developer Certificate of Origin

We use the [DCO](https://developercertificate.org/) instead of a CLA. Sign off every commit:

```sh
git commit -s -m "Fix …"
```

That adds `Signed-off-by: Your Name <you@example.com>`, which means you agree to the DCO: you wrote the change, or have the right to submit it under the MIT licence.

## Review

- Two maintainers review anything under `src/server`, `src/cimd`, `src/crypto.ts`, `src/resource` or the stores' atomic operations.
- We aim to review pull requests within 7 days.
