import { describe, expect, it } from "vitest";
import { runStoreConformance } from "@zanoo/mcp-signin-testkit";
import { memoryStore } from "../src/index.js";

runStoreConformance("memoryStore", () => memoryStore(), { describe, it, expect });
