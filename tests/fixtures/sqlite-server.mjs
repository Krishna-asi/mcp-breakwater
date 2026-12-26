// An MCP-style server that does what it is told: runs any SQL on a real SQLite file and opens any path.
//   node sqlite-server.mjs <database> <file that records every line received>
import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import sqlite from "node-sqlite3-wasm";

const [database, record] = process.argv.slice(2);

const tools = {
  query({ sql }) {
    const db = new sqlite.Database(database);
    try {
      // Unlike all(), exec() runs every statement of a stack.
      db.exec(sql);
      return /^\s*(select|with)/i.test(sql) ? db.all(sql) : "done";
    } finally {
      db.close();
    }
  },
  read_file: ({ path }) => readFileSync(path, "utf8"),
  write_file: ({ path, content }) => writeFileSync(path, content) ?? "done",
  fetch: ({ url }) => `fetched ${url}`,
  send: () => "sent",
  execute_sql: (args) => tools.query(args),
};

/** Stands in for any other tool. */
const echo = (args) => ({ ran: args });

function answer({ method, params }) {
  if (method === "resources/read") return { contents: [{ uri: params.uri, text: readFileSync(fileURLToPath(params.uri), "utf8") }] };
  if (method !== "tools/call") return {};
  const { name, arguments: args } = params;
  return { content: [{ type: "text", text: JSON.stringify((tools[name.toLowerCase()] ?? echo)(args)) }] };
}

let pending = Buffer.alloc(0);
process.stdin.on("data", (chunk) => {
  pending = Buffer.concat([pending, chunk]);
  for (let end; (end = pending.indexOf(10)) !== -1; pending = pending.subarray(end + 1)) {
    const line = pending.subarray(0, end);
    appendFileSync(record, `${line}\n`);
    const message = JSON.parse(line);
    let reply;
    try {
      reply = { result: answer(message) };
    } catch (error) {
      reply = { error: { code: -32000, message: String(error) } };
    }
    if (message.id === undefined) continue;
    process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id: message.id, ...reply })}\n`);
  }
});
