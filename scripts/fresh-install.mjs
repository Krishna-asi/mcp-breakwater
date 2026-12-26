// Checks that a new user is protected within 60 seconds: npm run test:install
//
// Does what a new user does, in a clean folder with an empty npm cache: runs "npx -y mcp-breakwater init"
// next to a client config with a real server, and then makes calls with the config that it wrote.
// mcp-breakwater comes from a registry on this computer, because the version to test is not on npm.
// That registry gets every other package from npm, so this needs the network.
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import spawn from "cross-spawn";

const LIMIT_S = 60;
const NPM = "https://registry.npmjs.org";
const repo = dirname(dirname(fileURLToPath(import.meta.url)));
// In GitHub Actions on Windows, the usual temp folder is on a drive that is several times slower.
const root = realpathSync(mkdtempSync(join(process.env.RUNNER_TEMP || tmpdir(), "breakwater-install-")));
const project = join(root, "my project");
const registry = await startRegistry();
const env = cleanEnv();

try {
  mkdirSync(project);
  writeFileSync(join(project, "customers.csv"), "name,email\nJane,jane@example.com\n");
  writeFileSync(join(project, ".env"), "PASSWORD=hunter2\n");
  const server = { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", project] };
  writeFileSync(join(project, ".mcp.json"), JSON.stringify({ mcpServers: { files: server } }, null, 2));

  const began = performance.now();
  const init = await run("npx", ["-y", "mcp-breakwater", "init", "--yes"]);
  const setUp = seconds(began);
  if (init.code !== 0) throw new Error(`init failed with exit code ${init.code}:\n${init.stderr}`);
  await use(JSON.parse(readFileSync(join(project, ".mcp.json"), "utf8")).mcpServers.files, async (call) => {
    const masked = await call("read_text_file", { path: join(project, "customers.csv") });
    expect(masked, "Jane,[REDACTED:EMAIL]");
    if (masked.includes("jane@example.com")) throw new Error("the email address was not masked");
    expect(await call("read_text_file", { path: join(project, ".env") }), "Blocked by mcp-breakwater rule");
  });
  const total = seconds(began);
  report("npx -y mcp-breakwater init, with an empty npm cache", setUp);
  report("Client start, a masked response and a blocked call", total - setUp);
  report("From nothing to protected", total, LIMIT_S);

  // The config that SPEC.md shows. Its server connects to the database only when a query reaches it.
  const example = /```json\n(\s*\{\s+"mcpServers"[\s\S]+?)```/.exec(readFileSync(join(repo, "SPEC.md"), "utf8"))[1];
  const start = performance.now();
  await use(Object.values(JSON.parse(example).mcpServers)[0], async (call) => {
    expect(await call("query", { sql: "DROP TABLE users" }), "Blocked by mcp-breakwater rule");
  });
  report("The config in SPEC.md, to the first blocked call", seconds(start), LIMIT_S);

  // Most of the time above is npm's. If this is slow too, so is the computer or the network.
  const alone = performance.now();
  await use(server, (call) => call("read_text_file", { path: join(project, "customers.csv") }), { ...env, npm_config_cache: join(root, "npm-cache-2") });
  report("For comparison: the first server without mcp-breakwater, with an empty npm cache", seconds(alone));
} catch (error) {
  console.error(`\nFAILED: ${error.message}`);
  process.exitCode = 1;
} finally {
  registry.close();
  registry.closeAllConnections();
  rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 200 });
}

function report(name, time, limit) {
  console.log(`${time.toFixed(1).padStart(6)} s  ${name}${limit ? ` (limit: ${limit} s)` : ""}`);
  if (limit && time > limit) throw new Error(`"${name}" took longer than ${limit} s`);
}

function seconds(since) {
  return (performance.now() - since) / 1_000;
}

function expect(text, part) {
  if (!text.includes(part)) throw new Error(`expected "${part}" in: ${text}`);
}

/** Starts a server as a client would, and closes it after use. */
async function use({ command, args }, act, itsEnv = env) {
  const client = new Client({ name: "fresh-install", version: "1.0.0" });
  const transport = new StdioClientTransport({ command, args, env: itsEnv, cwd: project, stderr: "pipe" });
  let stderr = "";
  transport.stderr.on("data", (chunk) => (stderr += chunk));
  try {
    await client.connect(transport);
    await act(async (name, params) => {
      try {
        const { content } = await client.callTool({ name, arguments: params });
        return content[0].text;
      } catch (error) {
        return error.message;
      }
    });
  } catch (error) {
    throw new Error(`${error.message}\n${stderr}`);
  } finally {
    await client.close();
  }
}

function run(command, args) {
  return new Promise((resolve, reject) => {
    // Not spawnSync, because the registry runs in this process.
    const child = spawn(command, args, { cwd: project, env, stdio: ["ignore", "ignore", "pipe"] });
    let stderr = "";
    child.stderr.on("data", (chunk) => (stderr += chunk));
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stderr }));
  });
}

/** Nothing of the user's: no home folder, no npm settings, and none that "npm run" passes on. */
function cleanEnv() {
  const home = join(root, "home");
  mkdirSync(home);
  const own = Object.entries(process.env).filter(([name]) => !/^npm_/i.test(name));
  return {
    ...Object.fromEntries(own),
    HOME: home,
    USERPROFILE: home,
    APPDATA: join(home, "AppData", "Roaming"),
    LOCALAPPDATA: join(home, "AppData", "Local"),
    XDG_CONFIG_HOME: join(home, ".config"),
    npm_config_cache: join(root, "npm-cache"),
    npm_config_registry: `http://127.0.0.1:${registry.address().port}/`,
  };
}

/** A registry with the package as npm would publish it. */
async function startRegistry() {
  const packed = spawn.sync("npm", ["pack", "--json", "--ignore-scripts", "--pack-destination", root], { cwd: repo, encoding: "utf8" });
  if (packed.status !== 0) throw new Error(`npm pack failed:\n${packed.stderr}`);
  const tarball = readFileSync(join(root, JSON.parse(packed.stdout)[0].filename));
  const { private: _, ...manifest } = JSON.parse(readFileSync(join(repo, "package.json"), "utf8"));
  const { name, version } = manifest;

  const server = createServer(async ({ url, method, headers }, response) => {
    try {
      if (method !== "GET") return response.writeHead(404).end();
      if (url === `/${name}/-/${name}-${version}.tgz`) return response.end(tarball);
      if (url === `/${name}`) {
        const integrity = `sha512-${createHash("sha512").update(tarball).digest("base64")}`;
        const dist = { tarball: `http://${headers.host}/${name}/-/${name}-${version}.tgz`, integrity };
        const versions = { [version]: { ...manifest, dist } };
        response.setHeader("content-type", "application/json");
        return response.end(JSON.stringify({ name, "dist-tags": { latest: version }, versions }));
      }
      const answer = await fetch(NPM + url, { headers: { accept: headers.accept ?? "*/*" } });
      response.writeHead(answer.status, { "content-type": answer.headers.get("content-type") ?? "application/octet-stream" });
      response.end(Buffer.from(await answer.arrayBuffer()));
    } catch {
      response.writeHead(502).end(); // npm tries again.
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return server;
}
