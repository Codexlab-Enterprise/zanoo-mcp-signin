#!/usr/bin/env node
// Publishes every package whose version is not on npm yet, with provenance.
// pnpm pack rewrites workspace: ranges; npm publish then uses trusted publishing (OIDC).
//
// Which dist-tag a new version gets (see chooseTag):
// - a stable version (1.2.3) → latest
// - a pre-release (0.9.0-beta.2) while the package has no stable version yet → latest,
//   so a plain `npm install` gets the newest beta
// - a pre-release once a stable version exists → its pre-release id (beta, rc, …),
//   so it never replaces the stable version for normal installs
// The tag is set by `npm publish --tag`, so CI needs no dist-tag permission.
//
// `node scripts/publish.mjs --dry-run` prints what it would do and publishes nothing.
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync, existsSync, rmSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const dryRun = process.argv.includes("--dry-run");

/** Pure: the dist-tag for `version`, given the versions already on npm. */
export function chooseTag(version, existingVersions) {
  const pre = version.split("-")[1];
  if (!pre) return "latest";
  const hasStable = existingVersions.some((v) => !v.includes("-"));
  if (!hasStable) return "latest";
  return pre.split(".")[0] || "next";
}

function npmVersions(name) {
  try {
    const out = execFileSync("npm", ["view", name, "versions", "--json"], { stdio: "pipe", encoding: "utf8" }).trim();
    const parsed = out ? JSON.parse(out) : [];
    return Array.isArray(parsed) ? parsed : [parsed];
  } catch (e) {
    if (String(e.stderr ?? "").includes("E404")) return []; // not on npm yet
    throw e; // network or auth trouble: stop rather than guess
  }
}

function main() {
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
    const existing = npmVersions(pj.name);
    if (existing.includes(pj.version)) {
      console.log(`${pj.name}@${pj.version} already on npm`);
      continue;
    }
    const tag = chooseTag(pj.version, existing);
    if (dryRun) {
      console.log(`would publish ${pj.name}@${pj.version} with tag ${tag}`);
      continue;
    }
    const tarball = execFileSync("pnpm", ["pack", "--pack-destination", root], { cwd: pkgDir, encoding: "utf8" }).trim().split("\n").pop();
    // Provenance is only possible from CI. The very first version of each package is published by
    // hand (npm only allows trusted publishing for packages that already exist); later ones come from CI.
    const provenance = process.env.GITHUB_ACTIONS === "true" ? ["--provenance"] : [];
    execFileSync("npm", ["publish", tarball, ...provenance, "--access", "public", "--tag", tag], { stdio: "inherit" });
    rmSync(tarball);
    console.log(`published ${pj.name}@${pj.version} (${tag})`);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
