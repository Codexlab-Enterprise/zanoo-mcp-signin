# Keys and rotation

```sh
npx mcp-signin keys generate > signing-key.json   # store the contents as a secret, then delete the file
```

**Supported keys:** EC P-256 (ES256, the default), RSA 2048+ (RS256) or Ed25519 (EdDSA). Shared-secret (HMAC) keys are refused: resource servers would need the secret to check tokens, so anyone who can check a token could also make one.

## Rotating

1. **Generate a new key.**
2. **Swap it in:**
   ```ts
   keys: { signing: NEW_KEY, previous: [OLD_KEY_PUBLIC_OR_PRIVATE] }
   ```
3. **Deploy.** New tokens use the new key. Both keys are published in `/oauth/jwks`, so tokens signed with the old one still check out.
4. **Remove the old key** after the access token life has passed (default 1 hour), plus a margin.

Resource servers that load keys from `jwksUri` pick up the new key by themselves: an unknown `kid` triggers a refresh, rate-limited to once every 30 s.
