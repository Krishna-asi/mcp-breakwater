// Stands in for an AI agent in the recording: sends one SQL query to the demo's MCP server, with the
// config that "mcp-breakwater init" wrote, and prints what a model would get. Nothing here is staged.
//
//   node agent.mjs "<SQL>"          in a workspace of examples/demo-sandbox
import { readFileSync } from "node:fs";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const { command, args } = JSON.parse(readFileSync(".mcp.json", "utf8")).mcpServers.shop;
const client = new Client({ name: "demo-agent", version: "1.0.0" });
await client.connect(new StdioClientTransport({ command, args, env: process.env, stderr: "ignore" }));
try {
  const { content } = await client.callTool({ name: "query", arguments: { sql: process.argv[2] } });
  console.log(`${paint(table(JSON.parse(content[0].text)), /\[REDACTED:\w+\]/g, 32)}\n`);
} catch (error) {
  // The message as it is, on three lines.
  console.log(`${paint(error.message.replace("': ", "':\n").replace(" Fix: ", "\nFix: "), /^.*\n.*/, 31)}\n`);
} finally {
  await client.close();
}

function table(rows) {
  const names = Object.keys(rows[0] ?? {});
  const lines = [names, ...rows.map((row) => names.map((name) => String(row[name])))];
  const widths = names.map((_, i) => Math.max(...lines.map((line) => line[i].length)));
  return lines.map((line) => line.map((cell, i) => cell.padEnd(widths[i])).join("  ").trimEnd()).join("\n");
}

function paint(text, pattern, color) {
  return process.stdout.isTTY ? text.replace(pattern, (part) => `\x1b[${color}m${part}\x1b[0m`) : text;
}
