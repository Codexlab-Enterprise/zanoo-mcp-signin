/**
 * Known MCP clients. Each preset says how to recognise the client's CIMD
 * client_id, what redirect URIs it is known to use, and when that was last
 * checked against the live document. The fetched document stays the source
 * of truth at run time; presets are for allow-lists, labels and warnings.
 */

import type { ClientRecord } from "../types.js";

export interface Preset {
  name: PresetName;
  label: string;
  /** CIMD client ids this client uses (exact). */
  clientIds: string[];
  /** Other CIMD client ids it may use (patterns). */
  clientIdPatterns: RegExp[];
  /** Redirect URIs seen in its live document or docs. */
  redirectUris: string[];
  redirectPatterns: RegExp[];
  /** Uses CIMD only if the server lists `none` and `client_id_metadata_document_supported`. */
  needsNoneAndCimdFlag: boolean;
  /** Falls back to Dynamic Client Registration when CIMD is not available. */
  fallsBackToDcr: boolean;
  docs: string[];
  /** Date the values were last checked against the live CIMD document or the docs. */
  verified: string;
  notes?: string;
}

export type PresetName = "chatgpt" | "claude" | "claude-code" | "vscode" | "mcp-inspector";

export const PRESETS: Record<PresetName, Preset> = {
  chatgpt: {
    name: "chatgpt",
    label: "ChatGPT",
    clientIds: ["https://chatgpt.com/oauth/client.json"],
    clientIdPatterns: [/^https:\/\/chatgpt\.com\/oauth\/[A-Za-z0-9_-]{1,128}\/client\.json$/],
    redirectUris: ["https://chatgpt.com/connector_platform_oauth_redirect"],
    redirectPatterns: [/^https:\/\/chatgpt\.com\/connector\/oauth\/[A-Za-z0-9_-]{1,128}$/],
    needsNoneAndCimdFlag: false,
    fallsBackToDcr: true,
    docs: ["https://developers.openai.com/apps-sdk/build/auth"],
    verified: "2026-12-19",
    notes:
      "The stable client id and redirect are used only when the server sends `iss` (RFC 9207); otherwise ChatGPT uses per-connection {callback_id} URLs. Its document prefers private_key_jwt but lists `none`, which this kit uses.",
  },
  claude: {
    name: "claude",
    label: "Claude",
    clientIds: ["https://claude.ai/oauth/mcp-oauth-client-metadata"],
    clientIdPatterns: [],
    redirectUris: ["https://claude.ai/api/mcp/auth_callback"],
    redirectPatterns: [],
    needsNoneAndCimdFlag: true,
    fallsBackToDcr: true,
    docs: ["https://claude.com/docs/connectors/building/authentication.md"],
    verified: "2026-12-19",
    notes:
      "Claude uses only the first authorization_servers entry and needs a real 401 to start sign-in. The client id URL was observed live; the docs describe the rule but do not print the URL.",
  },
  "claude-code": {
    name: "claude-code",
    label: "Claude Code",
    clientIds: ["https://claude.ai/oauth/claude-code-client-metadata"],
    clientIdPatterns: [],
    redirectUris: ["http://localhost/callback", "http://127.0.0.1/callback"],
    redirectPatterns: [],
    needsNoneAndCimdFlag: true,
    fallsBackToDcr: true,
    docs: ["https://claude.com/docs/connectors/building/authentication.md"],
    verified: "2026-12-19",
    notes: "Loopback redirect on a free port; the kit ignores the port for loopback redirects (RFC 8252).",
  },
  vscode: {
    name: "vscode",
    label: "Visual Studio Code",
    clientIds: ["https://vscode.dev/oauth/client-metadata.json"],
    clientIdPatterns: [],
    redirectUris: ["http://127.0.0.1:33418/", "https://vscode.dev/redirect"],
    redirectPatterns: [],
    needsNoneAndCimdFlag: false,
    fallsBackToDcr: true,
    docs: ["https://vscode.dev/oauth/client-metadata.json"],
    verified: "2026-12-19",
    notes: "Values read from the live document; VS Code's fallback order is not documented.",
  },
  "mcp-inspector": {
    name: "mcp-inspector",
    label: "MCP Inspector",
    clientIds: [],
    clientIdPatterns: [],
    redirectUris: [
      "http://localhost:6274/oauth/callback",
      "http://localhost:6274/oauth/callback/debug",
      "http://127.0.0.1:6276/oauth/callback",
    ],
    redirectPatterns: [],
    needsNoneAndCimdFlag: false,
    fallsBackToDcr: true,
    docs: ["https://github.com/modelcontextprotocol/inspector"],
    verified: "2026-12-19",
    notes: "Has no hosted CIMD document. Use inspectorClient() as a static client for local testing, or turn on DCR.",
  },
};

/** The preset a client id belongs to, if any. */
export function presetForClientId(clientId: string): Preset | undefined {
  return Object.values(PRESETS).find(
    (p) => p.clientIds.includes(clientId) || p.clientIdPatterns.some((re) => re.test(clientId)),
  );
}

/** An allow rule for CIMD client ids: only the named clients may connect. */
export function allowOnly(names: PresetName[]): (clientId: string) => boolean {
  const chosen = names.map((n) => {
    const p = PRESETS[n];
    if (!p) throw new Error(`Unknown preset "${n}"`);
    return p;
  });
  return (clientId) => chosen.some((p) => p.clientIds.includes(clientId) || p.clientIdPatterns.some((re) => re.test(clientId)));
}

/** A static public client for MCP Inspector, for local development only. */
export function inspectorClient(clientId = "mcp-inspector"): Omit<ClientRecord, "createdAt"> {
  return {
    clientId,
    kind: "static",
    name: "MCP Inspector",
    redirectUris: [...PRESETS["mcp-inspector"].redirectUris],
    tokenEndpointAuthMethod: "none",
  };
}

export interface MetadataLike {
  token_endpoint_auth_methods_supported?: string[];
  client_id_metadata_document_supported?: boolean;
  registration_endpoint?: string;
  authorization_response_iss_parameter_supported?: boolean;
  code_challenge_methods_supported?: string[];
}

/** Explains, in plain words, how each named client will behave with this metadata. */
export function checkMetadataFor(names: PresetName[], md: MetadataLike): string[] {
  const out: string[] = [];
  const cimd = md.client_id_metadata_document_supported === true;
  const none = md.token_endpoint_auth_methods_supported?.includes("none") ?? false;
  if (!md.code_challenge_methods_supported?.includes("S256"))
    out.push("code_challenge_methods_supported must include S256 or MCP clients refuse to sign in.");
  for (const n of names) {
    const p = PRESETS[n];
    if (p.clientIds.length === 0 && !md.registration_endpoint)
      out.push(`${p.label} has no metadata document; without registration (DCR) or a static client it cannot sign in.`);
    if (p.needsNoneAndCimdFlag && !(cimd && none))
      out.push(
        md.registration_endpoint
          ? `${p.label} will use Dynamic Client Registration, because metadata documents need both client_id_metadata_document_supported and "none".`
          : `${p.label} cannot sign in: it needs client_id_metadata_document_supported plus "none", or a registration endpoint.`,
      );
    if (n === "chatgpt" && !md.authorization_response_iss_parameter_supported)
      out.push("ChatGPT will use per-connection client ids and redirect URIs, because the server does not advertise `iss`.");
    if (n === "chatgpt" && !cimd && !md.registration_endpoint)
      out.push("ChatGPT cannot sign in without metadata documents or registration.");
  }
  return out;
}
