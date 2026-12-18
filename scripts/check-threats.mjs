#!/usr/bin/env node
// Fails if a THREATS.md row has no test id, or names a test id that no test contains.
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

const root = new URL("..", import.meta.url).pathname;
const md = readFileSync(join(root, "THREATS.md"), "utf8");
const rows = md.split("\n").filter((l) => /^\|\s*\d+\s*\|/.test(l));

const files = [];
const walk = (d) => {
  for (const f of readdirSync(d)) {
    if (f === "node_modules" || f === "dist") continue;
    const p = join(d, f);
    if (statSync(p).isDirectory()) walk(p);
    else if (/\.test\.ts$/.test(f)) files.push(p);
  }
};
walk(join(root, "packages"));
const tests = files.map((f) => readFileSync(f, "utf8")).join("\n");

let bad = 0;
for (const row of rows) {
  const n = row.split("|")[1].trim();
  const ids = [...row.matchAll(/T-[A-Z]+-\d+/g)].map((m) => m[0]);
  if (ids.length === 0) {
    console.error(`THREATS row ${n} has no test id`);
    bad++;
  }
  for (const id of ids) {
    if (!tests.includes(`[${id}]`)) {
      console.error(`THREATS row ${n}: no test is tagged [${id}]`);
      bad++;
    }
  }
}
if (bad) process.exit(1);
console.log(`THREATS.md: ${rows.length} rules, every one tied to tagged tests.`);
