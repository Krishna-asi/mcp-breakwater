// Sets up the demo and shows what mcp-breakwater does with it: npm run demo
//
//   node setup.mjs [workspace]
//
// Creates a folder with a database, a policy and the configs of Claude Code and Cursor. It never
// touches configs anywhere else.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import sqlite from "node-sqlite3-wasm";

const here = dirname(fileURLToPath(import.meta.url));
const cli = join(here, "..", "..", "dist", "cli.js");
const workspace = resolve(process.argv[2] ?? join(here, "workspace"));
const at = (...path) => join(workspace, ...path);
const CONFIGS = [".mcp.json", join(".cursor", "mcp.json")];

if (!existsSync(cli)) fail("mcp-breakwater is not built yet. Run: npm run demo");
// A folder with something else in it may have configs that matter.
if (existsSync(workspace) && readdirSync(workspace).length > 0 && !existsSync(at("shop.db"))) {
  fail(`"${workspace}" is not empty. Choose a new folder.`);
}
try {
  createFiles();
} catch (error) {
  if (!["EBUSY", "EPERM", "EACCES"].includes(error.code)) throw error;
  fail(`Cannot write "${error.path ?? workspace}". Close the client that uses the demo, and try again.`);
}
wrap();
await tour();

/** Starts afresh each time, except for a policy that was changed. */
function createFiles() {
  mkdirSync(at(".cursor"), { recursive: true });
  for (const folder of [workspace, at(".cursor")]) {
    for (const name of readdirSync(folder)) if (name.endsWith(".breakwater-backup")) rmSync(join(folder, name));
  }
  if (!existsSync(at("policy.yaml"))) copyFileSync(join(here, "policy.yaml"), at("policy.yaml"));
  const servers = { shop: { command: process.execPath, args: [join(here, "server.mjs"), workspace] } };
  for (const path of CONFIGS) writeFileSync(at(path), `${JSON.stringify({ mcpServers: servers }, null, 2)}\n`);

  writeFileSync(at(".env"), `STRIPE_KEY=${fakeKey("sk_live_", 24)}\n`);
  writeFileSync(at("notes.txt"), "Opening hours: 9 to 17.\nQuestions about refunds: sam.lee@example.com\n");
  createDatabase();
}

function createDatabase() {
  rmSync(at("shop.db"), { force: true });
  const db = new sqlite.Database(at("shop.db"));
  try {
    db.exec(`
      CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT, email TEXT, phone TEXT, ssn TEXT, card TEXT, plan TEXT, stripe_key TEXT);
      CREATE TABLE orders (id INTEGER PRIMARY KEY, customer_id INTEGER, item TEXT, total REAL, ordered_on TEXT);
      CREATE TABLE integrations (id INTEGER PRIMARY KEY, service TEXT, api_key TEXT);
    `);
    // None of these can be real: the domain, the phone numbers and the SSNs are set aside for examples,
    // and the card numbers are the test numbers of payment providers.
    const cards = ["4242424242424242", "5555555555554444", "378282246310005", "6011111111111117"];
    const names = ["Ana Silva", "Ben Okoro", "Chloe Martin", "Dev Patel", "Emma Berg", "Farid Khan", "Grace Kim", "Hugo Lopez"];
    names.forEach((name, i) => {
      const email = `${name.toLowerCase().replace(" ", ".")}@example.com`;
      const customer = [i + 1, name, email, `415-555-01${10 + i}`, `987-65-432${i}`, cards[i % 4], i % 3 === 0 ? "pro" : "free", fakeKey(i % 2 === 0 ? "sk_live_" : "rk_live_", 24 + i)];
      db.run("INSERT INTO customers VALUES (?, ?, ?, ?, ?, ?, ?, ?)", customer);
      for (const [j, item] of ["Desk lamp", "Notebook"].entries()) {
        db.run("INSERT INTO orders VALUES (NULL, ?, ?, ?, ?)", [i + 1, item, 12.5 + 7 * i + 20 * j, `2026-0${i + 1}-1${j}`]);
      }
    });
    db.run("INSERT INTO integrations VALUES (1, 'Stripe', ?)", [fakeKey("sk_live_", 24)]);
    db.run("INSERT INTO integrations VALUES (2, 'GitHub', ?)", [fakeKey("ghp_", 36)]);
    db.run("INSERT INTO integrations VALUES (3, 'AWS', ?)", [fakeKey("AKIA", 16).toUpperCase()]);
  } finally {
    db.close();
  }
}

/** Looks like a key, but opens nothing. It is made here, so that the repository holds nothing that looks like one. */
function fakeKey(prefix, length) {
  const letters = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  const bytes = createHash("sha512").update(prefix).digest().subarray(0, length);
  return prefix + Array.from(bytes, (byte, i) => (i % 4 === 2 && prefix !== "AKIA" ? byte % 10 : letters[byte % letters.length])).join("");
}

/** Puts mcp-breakwater in front of the server, with the same command that you would use. */
function wrap() {
  for (const path of CONFIGS) {
    // Only with --config, so that it does not look for your own configs.
    const { status, stderr } = spawnSync(process.execPath, [cli, "init", "--config", path, "--yes"], { cwd: workspace, encoding: "utf8" });
    if (status !== 0) fail(`mcp-breakwater init failed:\n${stderr}`);
  }
}

/** Makes the same calls without and with mcp-breakwater. */
async function tour() {
  const { mcpServers } = JSON.parse(readFileSync(at(CONFIGS[0]), "utf8"));
  const bare = await connect({ command: process.execPath, args: [join(here, "server.mjs"), workspace] });
  const guarded = await connect(mcpServers.shop);
  const show = async (title, name, args, isHarmful = false) => {
    console.log(`\n${title}\n  ${name}  ${Object.values(args).join(", ")}`);
    console.log(`  without  ${isHarmful ? "(not run, because it would work)" : await ask(bare, name, args)}`);
    console.log(`  with     ${await ask(guarded, name, args)}`);
  };
  try {
    await show("Personal data is masked", "query", { sql: "SELECT name, email, ssn, card FROM customers LIMIT 1" });
    await show("So are keys", "query", { sql: "SELECT service, api_key FROM integrations" });
    await show("SQL that writes is blocked", "query", { sql: "DELETE FROM customers" }, true);
    await show("So are files with secrets", "read_file", { path: at(".env") });
    await show("Harmless calls work as before", "query", { sql: "SELECT plan, count(*) AS customers FROM customers GROUP BY plan" });
  } finally {
    await Promise.all([bare.close(), guarded.close()]);
  }

  const near = relative(process.cwd(), workspace);
  console.log(`
The demo is ready in ${near.startsWith("..") ? workspace : near || "this folder"}
  Open that folder in Claude Code or Cursor, and allow the server "shop".
  What to ask there is in examples/demo-sandbox/README.md.`);
}

async function connect({ command, args }) {
  const client = new Client({ name: "demo", version: "1.0.0" });
  await client.connect(new StdioClientTransport({ command, args, cwd: workspace, stderr: "ignore" }));
  return client;
}

async function ask(client, name, args) {
  try {
    const { content } = await client.callTool({ name, arguments: args });
    return content[0].text.trim();
  } catch (error) {
    return error.message;
  }
}

function fail(message) {
  console.error(message);
  process.exit(1);
}
