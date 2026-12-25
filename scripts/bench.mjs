// Measures the time that the proxy adds to a whole tool call: npm run bench
//
// Every call is made twice, right after each other: straight to a server, and to the same server
// behind the built CLI. Both are real processes, and nothing is mocked. "Added" compares with the
// median of the direct calls, so noise in the slowest calls counts against the proxy.
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { cpus, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const SELF = fileURLToPath(import.meta.url);
const CLI = join(dirname(dirname(SELF)), "dist", "cli.js");
const KB = 1024;

/** A table such as a database server returns. Every fourth row has an email address, if there is anything to mask. */
function table(bytes, isSensitive) {
  const rows = [];
  for (let size = 2, id = 1; size < bytes; id++) {
    const contact = isSensitive && id % 4 === 0 ? `user${id}@example.com` : `room ${id}, building ${id % 9}`;
    rows.push({ id, name: `Customer ${id}`, contact, total: (id * 37) % 1000, created: "2026-03-14T09:26:53Z" });
    size += JSON.stringify(rows.at(-1)).length + 1;
  }
  return JSON.stringify(rows);
}

/** Answers each call with a table of the size that the call asks for. */
function serve() {
  const replies = new Map();
  let pending = "";
  process.stdin.setEncoding("utf8").on("data", (chunk) => {
    const lines = (pending + chunk).split("\n");
    pending = lines.pop();
    for (const line of lines) {
      const { id, params } = JSON.parse(line);
      const { bytes = 100, isSensitive = false } = params._meta;
      const key = `${bytes} ${isSensitive}`;
      if (!replies.has(key)) replies.set(key, JSON.stringify({ content: [{ type: "text", text: table(bytes, isSensitive) }] }));
      process.stdout.write(`{"jsonrpc":"2.0","id":${id},"result":${replies.get(key)}}\n`);
    }
  });
}

async function main() {
  const root = mkdtempSync(join(tmpdir(), "breakwater-bench-"));
  const [home, project] = ["home", "project"].map((name) => join(root, name));
  for (const folder of [home, project]) mkdirSync(folder);
  writeFileSync(join(project, "notes.txt"), "");
  writeFileSync(
    join(project, "named.yaml"),
    `version: "1"
extends: strict-readonly
rules:
  - id: strict-readonly/sql
    match: { tools: [query] }
    constraints: { sql_readonly_ast: { arg_field: sql, dialect: postgresql } }
    action: allow
`,
  );
  // Nothing here may touch the user's own log or configs.
  const env = { ...process.env, HOME: home, USERPROFILE: home, APPDATA: home, LOCALAPPDATA: home, XDG_CONFIG_HOME: home };
  const direct = [SELF, "server"];
  const behind = (...policy) => [CLI, ...policy, "--", process.execPath, ...direct];
  const running = [];
  const start = (args) => {
    const server = new Connection(spawn(process.execPath, args, { cwd: project, env, stdio: ["pipe", "pipe", "ignore"] }));
    running.push(server);
    return server;
  };

  const name = () => ({ name: "get_user", arguments: { id: 7 } });
  const sql = (i) => ({
    name: "query",
    arguments: {
      sql: `SELECT c.id, c.name, sum(o.total) AS total FROM customers c JOIN orders o ON o.customer_id = c.id WHERE c.id > ${i} AND o.status IN ('paid', 'sent') GROUP BY c.id, c.name ORDER BY total DESC LIMIT 50`,
    },
  });
  const file = () => ({ name: "read_file", arguments: { path: join(project, "notes.txt") } });
  const denied = (i) => ({ name: "query", arguments: { sql: `DELETE FROM customers WHERE id = ${i}` } });

  try {
    const plain = start(direct);
    const preset = start(behind("--preset", "strict-readonly"));
    const named = start(behind("--policy", join(project, "named.yaml")));
    const { version } = JSON.parse(readFileSync(join(dirname(dirname(SELF)), "package.json"), "utf8"));
    console.log(`mcp-breakwater ${version}, Node ${process.versions.node}, ${process.platform} ${process.arch}, ${cpus()[0]?.model.trim()}\n`);
    console.log("Times in ms                                calls  direct  direct p99  added  added p99");

    const compare = async (label, proxy, makeCall, { calls = 1_000, warmUp = 100, pause = 0, ...meta } = {}) => {
      const times = { direct: [], proxied: [] };
      for (let i = -warmUp; i < calls; i++) {
        const params = { ...makeCall(i + warmUp), _meta: meta };
        // Taking turns at going first, so that neither gains from it.
        const order = i % 2 === 0 ? ["direct", "proxied"] : ["proxied", "direct"];
        for (const kind of order) {
          if (pause > 0) await new Promise((done) => setTimeout(done, pause));
          const time = await (kind === "direct" ? plain : proxy).time(params, kind === "proxied" && makeCall === denied);
          if (i >= 0) times[kind].push(time);
        }
      }
      const base = quantile(times.direct, 0.5);
      const cells = [base, quantile(times.direct, 0.99), quantile(times.proxied, 0.5) - base, quantile(times.proxied, 0.99) - base];
      const [a, b, c, d] = cells.map((ms) => ms.toFixed(2));
      console.log(`${label.padEnd(42)} ${String(calls).padStart(5)}  ${a.padStart(6)}  ${b.padStart(10)}  ${c.padStart(5)}  ${d.padStart(9)}`);
    };

    await compare("Tool name only", preset, name);
    await compare("SQL, preset (three databases)", preset, sql);
    await compare("SQL, one named database", named, sql);
    await compare("File path", preset, file);
    await compare("Denied SQL", preset, denied);
    // A model makes a call now and then, so the processor has gone to a slower state in between.
    await compare("Tool name only, a call every 50 ms", preset, name, { calls: 100, warmUp: 5, pause: 25 });
    await compare("SQL, preset, a call every 50 ms", preset, sql, { calls: 100, warmUp: 5, pause: 25 });
    for (const [bytes, calls] of [[KB, 1_000], [10 * KB, 1_000], [30 * KB, 500], [60 * KB, 300], [100 * KB, 200], [KB * KB, 100]]) {
      for (const isSensitive of [false, true]) {
        const size = bytes >= KB * KB ? `${bytes / KB / KB} MB` : `${bytes / KB} KB`;
        await compare(`Response of ${size}, ${isSensitive ? "masked" : "nothing to mask"}`, preset, name, { calls, warmUp: 10, bytes, isSensitive });
      }
    }

    const startup = { direct: [], proxied: [], sql: [] };
    for (let i = 0; i < 10; i++) {
      for (const [kind, args, params] of [
        ["direct", direct, name()],
        ["proxied", behind("--preset", "strict-readonly"), name()],
        ["sql", behind("--preset", "strict-readonly"), sql(1)],
      ]) {
        const began = performance.now();
        const server = start(args);
        await server.time({ ...params, _meta: {} });
        startup[kind].push(performance.now() - began);
        await server.close();
      }
    }
    const [bare, proxied, first] = [startup.direct, startup.proxied, startup.sql].map((times) => quantile(times, 0.5));
    console.log(`\nFrom start to first answer, median of 10: ${bare.toFixed(0)} ms direct, ${proxied.toFixed(0)} ms proxied, ${first.toFixed(0)} ms if that is SQL`);
  } finally {
    await Promise.all(running.map((server) => server.close()));
    rmSync(root, { recursive: true, force: true, maxRetries: 10 });
  }
}

/** A client that makes one call at a time. */
class Connection {
  #count = 0;
  #chunks = [];
  #answer = { resolve() {}, reject() {} };

  constructor(child) {
    this.child = child;
    this.exited = new Promise((resolve) => child.once("exit", resolve));
    void this.exited.then(() => this.#answer.reject(new Error("a server stopped too early")));
    child.stdin.on("error", () => {});
    child.stdout.on("data", (chunk) => {
      this.#chunks.push(chunk);
      if (chunk.at(-1) === 10) this.#answer.resolve();
    });
  }

  /** Returns how long a call took, and throws if it did not end as expected. */
  async time(params, isDenied = false) {
    const id = ++this.#count;
    const line = `${JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params })}\n`;
    this.#chunks = [];
    const answered = new Promise((resolve, reject) => (this.#answer = { resolve, reject }));
    const began = performance.now();
    this.child.stdin.write(line);
    await answered;
    const time = performance.now() - began;
    const answer = JSON.parse(Buffer.concat(this.#chunks));
    if (answer.id !== id || "error" in answer !== isDenied) throw new Error(`unexpected answer: ${JSON.stringify(answer).slice(0, 300)}`);
    return time;
  }

  close() {
    this.child.stdin.end();
    return this.exited;
  }
}

function quantile(times, q) {
  return times.toSorted((a, b) => a - b)[Math.ceil(times.length * q) - 1];
}

if (process.argv[2] === "server") serve();
else await main();
