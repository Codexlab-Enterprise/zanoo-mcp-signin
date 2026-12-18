#!/usr/bin/env node
/**
 * mcp-signin-check <issuer> --resource <url> [options]
 *
 * Checks an MCP sign-in (OAuth 2.1) server over HTTP for the mistakes that matter.
 * Exit code 1 if any check FAILs.
 */
import { checkServer, formatReport, type CheckOptions } from "./check/index.js";

const HELP = `Usage: mcp-signin-check <issuer> --resource <url> [options]

  --resource <url>        MCP server URL (protected resource), exactly as users enter it   (required)
  --client-id <id>        a client that can sign in (else one is registered if the server offers DCR)
  --client-secret <s>     secret for a confidential client (sent with HTTP Basic)
  --redirect-uri <uri>    the client's registered redirect URI (default http://127.0.0.1:53682/callback)
  --scope <scopes>        scopes to ask for (default: the server's default)
  --resource-b <url>      another resource on the same issuer; a token for --resource must fail there
  --login-script <path>   ESM module: export default async ({ authorizeUrl, redirectUri }) => finalUrlWithCode
  --dcr                   run registration checks even if metadata does not list it
  --slow                  include checks that wait (code expiry, ~65 s)
  --timeout <ms>          per-request time limit (default 10000)
  --json                  print the report as JSON

Signing in: the server must either send the browser straight back with a code
(a test auto-approve login) or you pass --login-script to drive its login page.
`;

function parse(argv: string[]): (CheckOptions & { json: boolean }) | null {
  const o: Partial<CheckOptions> & { json: boolean } = { json: false };
  const positional: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    const val = () => {
      const v = argv[++i];
      if (v === undefined) throw new Error(`${a} needs a value`);
      return v;
    };
    switch (a) {
      case "--resource":
        o.resource = val();
        break;
      case "--client-id":
        o.clientId = val();
        break;
      case "--client-secret":
        o.clientSecret = val();
        break;
      case "--redirect-uri":
        o.redirectUri = val();
        break;
      case "--scope":
        o.scope = val();
        break;
      case "--resource-b":
        o.resourceB = val();
        break;
      case "--login-script":
        o.login = val();
        break;
      case "--timeout":
        o.timeoutMs = Number(val());
        break;
      case "--dcr":
        o.dcr = true;
        break;
      case "--slow":
        o.slow = true;
        break;
      case "--json":
        o.json = true;
        break;
      case "-h":
      case "--help":
        return null;
      default:
        if (a.startsWith("-")) throw new Error(`Unknown option ${a}`);
        positional.push(a);
    }
  }
  o.issuer = positional[0];
  if (!o.issuer || !o.resource) return null;
  return o as CheckOptions & { json: boolean };
}

async function main() {
  let opts: ReturnType<typeof parse>;
  try {
    opts = parse(process.argv.slice(2));
  } catch (e) {
    process.stderr.write(`${(e as Error).message}\n\n${HELP}`);
    process.exitCode = 2;
    return;
  }
  if (!opts) {
    process.stdout.write(HELP);
    process.exitCode = process.argv.includes("--help") || process.argv.includes("-h") ? 0 : 2;
    return;
  }
  const { json, ...options } = opts;
  const report = await checkServer(options);
  process.stdout.write(json ? `${JSON.stringify(report, null, 2)}\n` : `${formatReport(report)}\n`);
  process.exitCode = report.ok ? 0 : 1;
}

main().catch((e: unknown) => {
  process.stderr.write(`${e instanceof Error ? (e.stack ?? e.message) : String(e)}\n`);
  process.exitCode = 2;
});
