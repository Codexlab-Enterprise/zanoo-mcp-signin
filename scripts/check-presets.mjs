#!/usr/bin/env node
// Weekly: fetch each preset's live client metadata document and compare with the preset.
// Prints a markdown report; exits 1 if anything differs (CI then opens an issue).
const PRESETS = {
  chatgpt: { id: "https://chatgpt.com/oauth/client.json", redirects: ["https://chatgpt.com/connector_platform_oauth_redirect"] },
  claude: { id: "https://claude.ai/oauth/mcp-oauth-client-metadata", redirects: ["https://claude.ai/api/mcp/auth_callback"] },
  "claude-code": {
    id: "https://claude.ai/oauth/claude-code-client-metadata",
    redirects: ["http://localhost/callback", "http://127.0.0.1/callback"],
  },
  vscode: { id: "https://vscode.dev/oauth/client-metadata.json", redirects: ["http://127.0.0.1:33418/", "https://vscode.dev/redirect"] },
};
// Keep in step with packages/mcp-signin/src/presets/index.ts (a test checks they match).

let changed = false;
const lines = ["| Preset | Status | Detail |", "|---|---|---|"];
for (const [name, p] of Object.entries(PRESETS)) {
  try {
    const res = await fetch(p.id, { redirect: "manual", headers: { accept: "application/json" }, signal: AbortSignal.timeout(10_000) });
    if (res.status !== 200) throw new Error(`HTTP ${res.status}`);
    const doc = await res.json();
    const problems = [];
    if (doc.client_id !== p.id) problems.push(`client_id is ${doc.client_id}`);
    const live = [...(doc.redirect_uris ?? [])].sort();
    if (JSON.stringify(live) !== JSON.stringify([...p.redirects].sort())) problems.push(`redirect_uris are ${JSON.stringify(live)}`);
    const method = doc.token_endpoint_auth_method ?? "none";
    const supported = doc.token_endpoint_auth_methods_supported ?? [];
    if (method !== "none" && !supported.includes("none")) problems.push(`no longer allows "none" (method ${method})`);
    if (problems.length) {
      changed = true;
      lines.push(`| ${name} | CHANGED | ${problems.join("; ")} |`);
    } else lines.push(`| ${name} | ok | |`);
  } catch (e) {
    changed = true;
    lines.push(`| ${name} | UNREACHABLE | ${e.message} |`);
  }
}
console.log(lines.join("\n"));
if (changed) process.exit(1);
