// Replays one reported tool call through the built proxy: npm run replay -- <file.json> [--direct]
//
//   { "server": { "command": "npx", "args": ["-y", "some-server"], "env": {} },
//     "policy": "policy.yaml",
//     "call": { "name": "query", "arguments": { "sql": "SELECT 1" } } }
//
// Paths start at the folder of the file, and "policy" can also be the name of a preset. --direct then
// makes the same call without the proxy, to compare. That call is not checked by anything.
//
// It reads the server's lines as they are, because an SDK would hide or repair what a server does wrong.
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import spawn from "cross-spawn";

const LIMIT_MS = 90_000;
const CLI = join(dirname(dirname(fileURLToPath(import.meta.url))), "dist", "cli.js");
const args = process.argv.slice(2);
const file = args.find((arg) => !arg.startsWith("--"));
if (!file) {
  console.error("Usage: npm run replay -- <file.json> [--direct]");
  process.exit(2);
}
const { server, policy, call } = JSON.parse(readFileSync(file, "utf8"));
const command = [server.command, ...(server.args ?? [])];
const isPreset = ["strict-readonly", "dev-safe", "pii-only"].includes(policy);

await replay(`Through mcp-breakwater, with ${policy}`, [process.execPath, CLI, isPreset ? "--preset" : "--policy", policy, "--", ...command]);
if (args.includes("--direct")) await replay("Straight to the server", command);

async function replay(title, [program, ...rest]) {
  console.log(`\n${title}`);
  const child = spawn(program, rest, { cwd: dirname(resolve(file)), env: { ...process.env, ...server.env } });
  const ended = new Promise((done) => child.on("close", done).on("error", (error) => done(print("error", error.message))));
  const waiting = new Map();
  createInterface({ input: child.stderr }).on("line", (line) => print("stderr", line));
  createInterface({ input: child.stdout }).on("line", (line) => {
    try {
      const { id, method } = JSON.parse(line);
      if (method === undefined && waiting.has(id)) return waiting.get(id)(line);
      print("also sent", line);
    } catch {
      print("not JSON", line);
    }
  });
  child.stdin.on("error", () => {});
  const send = (message) => child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", ...message })}\n`);
  let id = 0;
  const ask = (method, params) =>
    new Promise((done) => {
      waiting.set(++id, done);
      send({ id, method, params });
    });
  const talk = async () => {
    await ask("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "replay", version: "1.0.0" } });
    send({ method: "notifications/initialized" });
    const { result } = JSON.parse(await ask("tools/list", {}));
    print("tools", (result?.tools ?? []).map(({ name }) => name).join(", ") || "none");
    print("answer", await ask("tools/call", call));
    return true;
  };
  let timer;
  const late = new Promise((done) => (timer = setTimeout(done, LIMIT_MS)));
  if (!(await Promise.race([talk(), ended.then(() => false), late]))) {
    print("no answer", `the server stopped, or took over ${LIMIT_MS / 1_000} s`);
    process.exitCode = 1;
  }
  clearTimeout(timer);
  child.stdin.end();
  const kill = setTimeout(() => stop(child), 3_000);
  await ended;
  clearTimeout(kill);
}

/** On Windows, npx runs the server in a process of its own, which kill() would leave behind. */
function stop(child) {
  if (process.platform !== "win32") return child.kill("SIGKILL");
  const system = join(process.env.SystemRoot, "System32");
  spawnSync(join(system, "taskkill.exe"), ["/pid", String(child.pid), "/t", "/f"], { cwd: system });
}

function print(label, text) {
  console.log(`  ${label.padEnd(9)}  ${text}`);
}
