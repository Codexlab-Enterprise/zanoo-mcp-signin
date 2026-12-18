#!/usr/bin/env bash
# Runs the official MCP authorization conformance suite against the TEST-ONLY
# conformance server (examples/conformance-server, already running on :4100).
# The suite prints a sign-in link and waits; the test server approves without a
# login, so following the link with curl completes it. The suite exits 0 even
# when a scenario fails, so the summary line decides the result.
set -euo pipefail
VERSION="${CONFORMANCE_VERSION:-0.2.0}"
out="$(mktemp)"
npx -y "@modelcontextprotocol/conformance@${VERSION}" authorization \
  --url http://127.0.0.1:4100/oauth --client-id conformance \
  --resource http://127.0.0.1:4100/mcp --port 3000 --spec-version 2026-07-28 >"$out" 2>&1 &
pid=$!
url=""
for _ in $(seq 1 120); do
  url="$(grep -o 'http://127.0.0.1:4100/oauth/authorize?[^ ]*' "$out" | head -1 || true)"
  [ -n "$url" ] && break
  sleep 1
done
[ -n "$url" ] || { cat "$out"; echo "No sign-in link printed"; exit 1; }
sleep 2 # let its callback server start
curl -fsS -L -o /dev/null "$url"
wait "$pid" || true
cat "$out"
grep -Eq '^Total: [0-9]+ passed, 0 failed' "$out" || { echo "Conformance failures"; exit 1; }
