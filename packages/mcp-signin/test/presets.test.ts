import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { PRESETS, allowOnly, checkMetadataFor, inspectorClient, presetForClientId } from "../src/presets/index.js";

describe("presets", () => {
  it("recognise each host's client ids, including ChatGPT's per-connection form", () => {
    expect(presetForClientId("https://chatgpt.com/oauth/client.json")?.name).toBe("chatgpt");
    expect(presetForClientId("https://chatgpt.com/oauth/abc_123/client.json")?.name).toBe("chatgpt");
    expect(presetForClientId("https://chatgpt.com/oauth/../client.json")).toBeUndefined();
    expect(presetForClientId("https://claude.ai/oauth/mcp-oauth-client-metadata")?.name).toBe("claude");
    expect(presetForClientId("https://claude.ai/oauth/claude-code-client-metadata")?.name).toBe("claude-code");
    expect(presetForClientId("https://evil.test/oauth/client.json")).toBeUndefined();
  });

  it("allowOnly lets only the named hosts in", () => {
    const allow = allowOnly(["chatgpt", "claude"]);
    expect(allow("https://chatgpt.com/oauth/client.json")).toBe(true);
    expect(allow("https://claude.ai/oauth/mcp-oauth-client-metadata")).toBe(true);
    expect(allow("https://claude.ai/oauth/claude-code-client-metadata")).toBe(false);
    expect(allow("https://chatgpt.com.evil.test/oauth/client.json")).toBe(false);
  });

  it("the kit's own metadata satisfies ChatGPT, Claude and Claude Code", () => {
    const md = {
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none", "client_secret_basic"],
      client_id_metadata_document_supported: true,
      authorization_response_iss_parameter_supported: true,
    };
    expect(checkMetadataFor(["chatgpt", "claude", "claude-code", "vscode"], md)).toEqual([]);
  });

  it("inspectorClient is a public static client with Inspector's callbacks", () => {
    expect(inspectorClient()).toMatchObject({ kind: "static", tokenEndpointAuthMethod: "none" });
    expect(inspectorClient().redirectUris).toContain("http://localhost:6274/oauth/callback");
  });

  it("the weekly live check uses the same values as the presets", () => {
    const script = readFileSync(new URL("../../../scripts/check-presets.mjs", import.meta.url), "utf8");
    for (const name of ["chatgpt", "claude", "claude-code", "vscode"] as const) {
      const p = PRESETS[name];
      expect(script).toContain(p.clientIds[0]!);
      for (const r of p.redirectUris) expect(script).toContain(r);
    }
  });
});
