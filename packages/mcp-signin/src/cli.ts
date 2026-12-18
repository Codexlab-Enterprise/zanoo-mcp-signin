#!/usr/bin/env node
/**
 * npx mcp-signin keys generate [--alg ES256|RS256|EdDSA]
 *   Prints a new private signing key (JWK) on one line. Store it as a secret.
 * npx mcp-signin keys public '<private jwk json>'
 *   Prints the public part, e.g. to check what will be published.
 */
import { generateSigningKey, type SigningAlg } from "./tokens/keys.js";

const [, , group, cmd, ...rest] = process.argv;

async function main() {
  if (group === "keys" && cmd === "generate") {
    const i = rest.indexOf("--alg");
    const alg = (i >= 0 ? rest[i + 1] : "ES256") as SigningAlg;
    if (!["ES256", "RS256", "EdDSA"].includes(alg)) throw new Error("--alg must be ES256, RS256 or EdDSA");
    process.stdout.write(`${JSON.stringify(await generateSigningKey(alg))}\n`);
    return;
  }
  if (group === "keys" && cmd === "public") {
    const jwk = JSON.parse(rest[0] ?? "{}") as Record<string, unknown>;
    for (const f of ["d", "p", "q", "dp", "dq", "qi", "k", "oth"]) delete jwk[f];
    process.stdout.write(`${JSON.stringify(jwk)}\n`);
    return;
  }
  process.stderr.write("Usage:\n  mcp-signin keys generate [--alg ES256|RS256|EdDSA]\n  mcp-signin keys public '<private jwk>'\n");
  process.exitCode = 1;
}

main().catch((e: unknown) => {
  process.stderr.write(`${e instanceof Error ? e.message : String(e)}\n`);
  process.exitCode = 1;
});
