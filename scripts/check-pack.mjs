#!/usr/bin/env node
// Each published package may contain only dist/, README.md, LICENSE and package.json.
import { execFileSync } from "node:child_process";
import { readdirSync, existsSync } from "node:fs";
import { join } from "node:path";

const root = new URL("..", import.meta.url).pathname;
let bad = 0;
for (const dir of readdirSync(join(root, "packages"))) {
  const pkg = join(root, "packages", dir);
  if (!existsSync(join(pkg, "package.json"))) continue;
  const out = JSON.parse(execFileSync("npm", ["pack", "--dry-run", "--json"], { cwd: pkg, encoding: "utf8" }));
  for (const f of out[0].files) {
    if (!/^(dist\/|README\.md$|LICENSE$|package\.json$)/.test(f.path)) {
      console.error(`${dir}: unexpected file in package: ${f.path}`);
      bad++;
    }
    if (/\.(env|pem|key)$/.test(f.path) || /secret/i.test(f.path)) {
      console.error(`${dir}: suspicious file: ${f.path}`);
      bad++;
    }
  }
  console.log(`${dir}: ${out[0].files.length} files, ${out[0].size} bytes`);
}
if (bad) process.exit(1);
