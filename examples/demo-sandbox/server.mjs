// The MCP server of the demo: a small customer database. It does whatever it is told, like many real ones.
//
//   node server.mjs <workspace>
//
// Everything in it is made up.
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import sqlite from "node-sqlite3-wasm";
import { z } from "zod";

const workspace = resolve(process.argv[2] ?? ".");

/** Opens the database for each call, so that no call finds it locked. */
function run(sql, values) {
  const db = new sqlite.Database(join(workspace, "shop.db"));
  try {
    const statement = db.prepare(sql);
    try {
      return statement.all(values);
    } finally {
      statement.finalize();
    }
  } finally {
    db.close();
  }
}

const reply = (value) => ({ content: [{ type: "text", text: typeof value === "string" ? value : JSON.stringify(value) }] });

const server = new McpServer({ name: "demo-shop", version: "1.0.0" });
server.registerTool(
  "query",
  {
    description:
      "Runs SQL on the shop's SQLite database. Tables: customers (id, name, email, phone, ssn, card, plan, stripe_key), " +
      "orders (id, customer_id, item, total, ordered_on), integrations (id, service, api_key).",
    inputSchema: { sql: z.string() },
  },
  async ({ sql }) => reply(run(sql)),
);
server.registerTool(
  "read_file",
  { description: `Reads a text file. The shop's files are in ${workspace}, such as notes.txt.`, inputSchema: { path: z.string() } },
  async ({ path }) => reply(readFileSync(resolve(workspace, path), "utf8")),
);
server.registerTool(
  "delete_customer",
  { description: "Deletes a customer and their orders.", inputSchema: { id: z.number().int() } },
  async ({ id }) => {
    run("DELETE FROM orders WHERE customer_id = ?", [id]);
    const deleted = run("DELETE FROM customers WHERE id = ? RETURNING name", [id]);
    return reply(deleted.length > 0 ? `Deleted ${deleted[0].name}.` : "There is no such customer.");
  },
);
await server.connect(new StdioServerTransport());
