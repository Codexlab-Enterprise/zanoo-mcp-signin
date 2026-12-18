import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

const src = (p: string) => fileURLToPath(new URL(`./packages/${p}`, import.meta.url));

export default defineConfig({
  resolve: {
    alias: [
      { find: /^@zanoo\/mcp-signin\/resource$/, replacement: src("mcp-signin/src/resource/index.ts") },
      { find: /^@zanoo\/mcp-signin\/presets$/, replacement: src("mcp-signin/src/presets/index.ts") },
      { find: /^@zanoo\/mcp-signin\/(express|fastify|hono|node)$/, replacement: src("mcp-signin/src/adapters/$1.ts") },
      { find: /^@zanoo\/mcp-signin\/cimd-node$/, replacement: src("mcp-signin/src/cimd/node.ts") },
      { find: /^@zanoo\/mcp-signin$/, replacement: src("mcp-signin/src/index.ts") },
      { find: /^@zanoo\/mcp-signin-testkit$/, replacement: src("mcp-signin-testkit/src/index.ts") },
      { find: /^@zanoo\/mcp-signin-mongodb$/, replacement: src("mcp-signin-mongodb/src/index.ts") },
      { find: /^@zanoo\/mcp-signin-redis$/, replacement: src("mcp-signin-redis/src/index.ts") },
      { find: /^@zanoo\/mcp-signin-postgres$/, replacement: src("mcp-signin-postgres/src/index.ts") },
    ],
  },
  test: {
    include: ["packages/*/test/**/*.test.ts"],
    testTimeout: 30_000,
    hookTimeout: 180_000,
  },
});
