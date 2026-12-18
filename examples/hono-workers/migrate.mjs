// Run once from your machine: DATABASE_URL=postgres://... node migrate.mjs
import pg from "pg";
import { migrate } from "@zanoo/mcp-signin-postgres";

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
await migrate((text, params) => pool.query(text, params));
await pool.end();
console.log("mcp-signin tables are ready");
