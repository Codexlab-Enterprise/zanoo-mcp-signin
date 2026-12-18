#!/usr/bin/env node
// Publishes every package whose version is not on npm yet, with provenance.
// pnpm pack rewrites workspace: ranges; npm publish then uses trusted publishing (OIDC).
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync, existsSync, rmSync } from "node:fs";
import { join } from "node:path";

const root = new URL("..", import.meta.url).pathname;
for (const dir of readdirSync(join(root, "packages"))) {
  const pkgDir = join(root, "packages", dir);
  const pjPath = join(pkgDir, "package.json");
  if (!existsSync(pjPath)) continue;
  const pj = JSON.parse(readFileSync(pjPath, "utf8"));
  if (pj.private) continue;
  if (pj.version === "0.0.0") {
    console.error(`${pj.name} is still 0.0.0: add a changeset (pnpm changeset) before publishing`);
    process.exit(1);
  }
  let published = false;
  try {
    execFileSync("npm", ["view", `${pj.name}@${pj.version}`, "version"], { stdio: "pipe" });
    published = true;
  } catch {}
  if (published) {
    console.log(`${pj.name}@${pj.version} already on npm`);
    continue;
  }
  const tarball = execFileSync("pnpm", ["pack", "--pack-destination", root], { cwd: pkgDir, encoding: "utf8" }).trim().split("\n").pop();
  const tag = pj.version.includes("-") ? pj.version.split("-")[1].split(".")[0] || "next" : "latest";
  // Provenance is only possible from CI. The very first version of each package is published by
  // hand (npm only allows trusted publishing for packages that already exist); later ones come from CI.
  const provenance = process.env.GITHUB_ACTIONS === "true" ? ["--provenance"] : [];
  execFileSync("npm", ["publish", tarball, ...provenance, "--access", "public", "--tag", tag], { stdio: "inherit" });
  rmSync(tarball);
  console.log(`published ${pj.name}@${pj.version} (${tag})`);
}
