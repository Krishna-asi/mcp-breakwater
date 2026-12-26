// The package as users get it: packed by npm, and started by the real npx with an empty cache.
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import spawn from "cross-spawn";
import { afterAll, beforeAll, expect, it } from "vitest";

const SDK_SERVER = resolve("tests/fixtures/sdk-server.mjs");
const root = realpathSync(mkdtempSync(join(tmpdir(), "breakwater-npx-")));
afterAll(() => rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));

const project = join(root, "Zoë's project");
let pack: string;
let count = 0;
/** Nothing may come from the network: the package has no dependencies. */
const env = () => ({ ...(process.env as Record<string, string>), npm_config_cache: join(root, `npm cache ${++count}`), npm_config_offline: "true" });
const npx = (...args: string[]) => ["-y", `--package=${pack}`, "--", "mcp-breakwater", ...args];

beforeAll(() => {
  mkdirSync(project);
  // The global setup has already built it.
  const { stdout, stderr, status } = spawn.sync("npm", ["pack", "--json", "--ignore-scripts", "--pack-destination", root], { encoding: "utf8" });
  if (status !== 0) throw new Error(stderr);
  const [{ filename, files }] = JSON.parse(stdout);
  pack = join(root, filename);
  expect(files.map(({ path }: { path: string }) => path).sort()).toEqual([
    "LICENSE",
    "NOTICE",
    "README.md",
    "SECURITY.md",
    "dist/THIRD_PARTY_LICENSES.txt",
    "dist/cli.js",
    "package.json",
  ]);
}, 60_000);

it("prints only the version", { timeout: 60_000 }, () => {
  const { status, stdout } = spawn.sync("npx", npx("--version"), { encoding: "utf8", cwd: project, env: env() });
  expect({ status, stdout }).toEqual({ status: 0, stdout: `${JSON.parse(readFileSync("package.json", "utf8")).version}\n` });
});

it("serves a client from a folder with a space and other letters", { timeout: 60_000 }, async () => {
  writeFileSync(join(project, "my policy.yaml"), 'version: "1"\nextends: dev-safe\n');
  const args = npx("--policy", join(project, "my policy.yaml"), "--", process.execPath, SDK_SERVER);
  const errors: Error[] = [];
  const client = new Client({ name: "test", version: "1.0.0" });
  // Anything on stdout that is not a message is an error here.
  client.onerror = (error) => errors.push(error);
  await client.connect(new StdioClientTransport({ command: "npx", args, cwd: project, env: env(), stderr: "ignore" }));
  const result = await client.callTool({ name: "greet", arguments: { name: "jane@example.com" } });
  expect(result.content).toEqual([{ type: "text", text: "Hello, [REDACTED:EMAIL]" }]);
  await client.close();
  expect(errors).toEqual([]);
});

it("init writes a config that starts npx, not a file in its cache", { timeout: 60_000 }, () => {
  writeFileSync(join(project, ".mcp.json"), JSON.stringify({ mcpServers: { a: { command: process.execPath, args: [SDK_SERVER] } } }));
  const { status, stderr } = spawn.sync("npx", npx("wrap", "--preset", "dev-safe", "--config", ".mcp.json", "--yes"), { encoding: "utf8", cwd: project, env: env() });
  expect(status, stderr).toBe(0);
  const { version } = JSON.parse(readFileSync("package.json", "utf8"));
  expect(JSON.parse(readFileSync(join(project, ".mcp.json"), "utf8")).mcpServers.a).toEqual({
    command: "npx",
    args: ["-y", `mcp-breakwater@${version}`, "--preset", "dev-safe", "--", process.execPath, SDK_SERVER],
  });
});

it("a newer version updates such a config, and keeps its policy", { timeout: 60_000 }, () => {
  const server = (version: string) => ({ command: "npx", args: ["-y", `mcp-breakwater@${version}`, "--preset", "pii-only", "--", process.execPath, SDK_SERVER] });
  writeFileSync(join(project, ".mcp.json"), JSON.stringify({ mcpServers: { a: server("0.0.0-old") } }));
  const { status, stderr } = spawn.sync("npx", npx("wrap", "--config", ".mcp.json", "--yes"), { encoding: "utf8", cwd: project, env: env() });
  expect(status, stderr).toBe(0);
  const { version } = JSON.parse(readFileSync("package.json", "utf8"));
  expect(JSON.parse(readFileSync(join(project, ".mcp.json"), "utf8")).mcpServers.a).toEqual(server(version));
});
