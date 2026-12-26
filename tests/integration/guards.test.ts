// The rule engine and guards of M4, in front of a real server, a real SQLite file and real folders.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import sqlite from "node-sqlite3-wasm";
import { afterEach, describe, expect, it } from "vitest";
import { keys } from "../fixtures/fakes.js";
import { isWindows, linkFolder, ProxyProcess, tempDir } from "./harness.js";

const SERVER = resolve("tests/fixtures/sqlite-server.mjs");

const POLICY = `version: "1"
rules:
  - id: sql
    match: { tools: [query] }
    constraints: { sql_readonly_ast: { arg_field: [sql, query], dialect: sqlite } }
    action: allow
  - id: files
    match: { tools: ["*_file"] }
    constraints: { path_jail: { arg_field: path, allowed_roots: ["./"], deny_globs: [.env, "**/*.pem", "**/.ssh/**"] } }
    action: allow
  - id: resources
    match: { resources: ["file://**"] }
    constraints: { path_jail: { allowed_roots: ["./"], deny_globs: [.env] } }
    action: allow
  - id: fetch
    match: { tools: [fetch] }
    constraints: { url_allowlist: { arg_field: url, allowed_domains: [docs.github.com, "*.example.com"] } }
    action: allow
  - id: send
    match: { tools: [send] }
    constraints: { block_secrets: true }
    action: allow
  - id: send-prod
    match: { tools: [send], args: { environment: "^prod" } }
    action: deny
`;
const OPEN = 'version: "1"\ndefaults: { action: allow }\n';

// Windows cannot delete a folder while a process runs in it.
const running: ProxyProcess[] = [];
afterEach(async () => void (await Promise.all(running.splice(0).map((proxy) => proxy.close()))));

/** A project folder with a policy, a database and secrets, inside a folder that holds another secret. */
function start(policy: string | string[] = POLICY) {
  const outside = tempDir();
  const project = join(outside, "my project");
  mkdirSync(join(project, "src"), { recursive: true });
  for (const [path, text] of [
    ["policy.yaml", typeof policy === "string" ? policy : ""],
    ["notes.txt", "safe notes"],
    [".env", "TOP-SECRET"],
    ["server-key.pem", "TOP-SECRET"],
    ["../outside.txt", "TOP-SECRET"],
  ] as const) {
    writeFileSync(join(project, path), text);
  }
  const database = join(outside, "data.db");
  const db = new sqlite.Database(database);
  db.exec("CREATE TABLE users (id INTEGER, name TEXT); INSERT INTO users VALUES (1, 'Ann'), (2, 'Bo'); CREATE TABLE t (a); INSERT INTO t VALUES (1)");
  db.close();

  const record = join(outside, "received");
  writeFileSync(record, "");
  const options = typeof policy === "string" ? ["--policy", join(project, "policy.yaml")] : policy;
  const proxy = new ProxyProcess([process.execPath, SERVER, database, record], options, { cwd: project });
  running.push(proxy);
  let id = 0;
  return {
    proxy,
    outside,
    project,
    call: (name: string, args: unknown) => proxy.request(++id, "tools/call", { name, arguments: args }),
    read: (uri: string) => proxy.request(++id, "resources/read", { uri }),
    received: () => readFileSync(record, "utf8").split("\n").slice(0, -1),
    users: () => {
      const db = new sqlite.Database(database);
      try {
        return db.all("SELECT name FROM sqlite_master UNION ALL SELECT name FROM users").map(({ name }) => name);
      } finally {
        db.close();
      }
    },
  };
}

const text = ({ result }: any) => JSON.parse(result.content[0].text);
const denial = (rule_id: string, reason: string) => ({
  error: { code: -31001, message: expect.stringContaining(`Blocked by mcp-breakwater rule '${rule_id}': `), data: { rule_id, reason } },
});

const WRITES = {
  "a DELETE": "DELETE FROM users",
  "a DROP in mixed case": "dRoP tAbLe users",
  "stacked statements": "SELECT 1; DELETE FROM users",
  "a comment in front": "/* SELECT */ DELETE FROM users",
  "a comment inside a keyword's gap": "SELECT 1;/**/DELETE/**/FROM/**/users",
  "WITH ... DELETE": "WITH x AS (SELECT 1) DELETE FROM users",
  "WITH ... UPDATE": "with x as (select 1) update users set name = 'x'",
  "WITH ... INSERT": "WITH x AS (SELECT 9) INSERT INTO users SELECT 9, 'x' FROM x",
  "a string that ends early in SQLite": `SELECT '\\'; DELETE FROM users; --'`,
  "a DELETE that PostgreSQL's parser takes for a SELECT": `WITH x AS (SELECT a['] FROM t) DELETE FROM users WHERE EXISTS (SELECT 1 "'] FROM t) SELECT (a[") OR EXISTS (SELECT 1 ["])`,
  "a PRAGMA": "PRAGMA user_version = 7",
};

describe("sql_readonly_ast on a real database", () => {
  // Without this test, statements that fail anyway would look as if they had been blocked.
  it("is needed: without a rule, these statements write", async () => {
    const { call, users } = start(OPEN);
    const before = users();
    await call("query", { sql: WRITES["WITH ... DELETE"] });
    expect(users()).not.toEqual(before);
    await call("query", { sql: `INSERT INTO users VALUES (1, 'Ann'); ${WRITES["a string that ends early in SQLite"]}` });
    await call("query", { sql: "INSERT INTO users VALUES (1, 'Ann')" });
    expect(users()).toEqual(["users", "t", "Ann"]);
    await call("query", { sql: WRITES["stacked statements"] });
    expect(users()).toEqual(["users", "t"]);
    await call("query", { sql: "INSERT INTO users VALUES (1, 'Ann')" });
    await call("query", { sql: WRITES["a DELETE that PostgreSQL's parser takes for a SELECT"] });
    expect(users()).toEqual(["users", "t"]);
    await call("query", { sql: WRITES["a DROP in mixed case"] }).then(() => expect(users).toThrow(/no such table/));
  });

  it("denies writes before they reach the server", async () => {
    const { call, users, received, proxy } = start();
    const before = users();
    for (const [name, sql] of Object.entries(WRITES)) {
      const reply = await call("query", { sql });
      expect(reply, name).toMatchObject({ error: { code: -31001, data: { rule_id: "sql" } } });
      expect(reply.error.message).not.toContain("users");
    }
    expect(await call("QUERY", { SQL: WRITES["a DELETE"] })).toMatchObject(denial("sql", "sql_not_read_only"));
    expect(await call("query", { sql: "SELECT 1", query: "DELETE FROM users" })).toMatchObject(denial("sql", "sql_not_read_only"));
    expect(await call("query", { statement: "SELECT 1" })).toMatchObject(denial("sql", "missing_argument"));
    expect(await call("query", { sql: { text: "SELECT 1" } })).toMatchObject(denial("sql", "invalid_argument"));
    expect(received()).toEqual([]);
    expect(users()).toEqual(before);
    await proxy.close();
    expect(proxy.stderr).not.toContain("users");
  });

  it("lets reads through", async () => {
    const { call } = start();
    expect(text(await call("query", { sql: "SELECT name FROM users WHERE name <> 'delete' ORDER BY id;" }))).toEqual([{ name: "Ann" }, { name: "Bo" }]);
    expect(text(await call("query", { sql: "WITH x AS (SELECT max(id) AS n FROM users) SELECT n FROM x" }))).toEqual([{ n: 2 }]);
  });

  it("stops a text that would keep the parser busy for years, and goes on", async () => {
    const { call, received } = start(POLICY.replace("dialect: sqlite", "dialect: postgresql"));
    expect(await call("query", { sql: `SELECT 1 FROM t WHERE ${"(".repeat(40)}a=1 !${")".repeat(40)}` })).toMatchObject(denial("sql", "check_failed"));
    expect(received()).toEqual([]);
    expect(text(await call("query", { sql: "SELECT 1 AS n" }))).toEqual([{ n: 1 }]);
  });

  it("checks a call that arrives in pieces", async () => {
    const { proxy, received, users } = start();
    const before = users();
    const line = (id: number, sql: string) =>
      Buffer.from(`${JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "query", arguments: { sql } } })}\n`);
    const all = Buffer.concat([line(1, "SELECT 'é€😀' AS s"), line(2, "WITH é AS (SELECT 1) DELETE FROM users")]);
    for (let i = 0; i < all.length; i += 7) {
      proxy.write(all.subarray(i, i + 7));
      await new Promise((done) => setTimeout(done, 1));
    }
    expect(await proxy.reply(2)).toMatchObject(denial("sql", "sql_not_read_only"));
    expect(text(await proxy.reply(1))).toEqual([{ s: "é€😀" }]);
    expect(received().map((received) => `${received}\n`)).toEqual([line(1, "SELECT 'é€😀' AS s").toString()]);
    expect(users()).toEqual(before);
  });
});

describe("path_jail on real folders", () => {
  it("lets files in the project through", async () => {
    const { call, read, project } = start();
    const absolute = join(project, "notes.txt");
    for (const path of ["notes.txt", "./src/../notes.txt", absolute]) expect(text(await call("read_file", { path }))).toBe("safe notes");
    expect(text(await call("write_file", { path: "src/new.txt", content: "x" }))).toBe("done");
    expect(readFileSync(join(project, "src", "new.txt"), "utf8")).toBe("x");
    expect((await read(pathToFileURL(absolute).href)).result.contents[0].text).toBe("safe notes");
  });

  it("denies everything else before it reaches the server", async () => {
    const { call, read, received, project, outside } = start();
    linkFolder(outside, join(project, "link"));
    const paths = [
      "../outside.txt",
      "src/../../outside.txt",
      join(outside, "outside.txt"),
      "link/outside.txt",
      "link/new.txt",
      "%2e%2e/outside.txt",
      ".env",
      "src/../.env",
      "server-key.pem",
      "src/.ssh/id_rsa",
      "policy.yaml",
      "~/.mcp-breakwater/audit.jsonl",
      join(homedir(), ".mcp-breakwater", "audit.jsonl"),
      '["../outside.txt"]',
      "notes.txt\0.png",
      pathToFileURL(join(outside, "outside.txt")).href,
      ...(isWindows ? [".ENV", ".env::$DATA", "server-key.pem.", "NUL", "//localhost/c$/x", "\\\\?\\C:\\x", "C:notes.txt"] : []),
    ];
    for (const path of paths) {
      const reply = await call("write_file", { path, content: "x" });
      expect(reply, path).toMatchObject({ error: { code: -31001, data: { rule_id: "files" } } });
    }
    const root = pathToFileURL(project).href;
    for (const uri of [`${root}/.env`, `${root}/%2eenv`, `${root}/src/%2e%2e/%2e%2e/outside.txt`, `${root}/src%2f..%2f..%2foutside.txt`]) {
      for (const form of [uri, uri.replace("file:", "FILE:"), uri.replace("file:///", "file:/")]) {
        expect(await read(form), form).toMatchObject(denial("resources", "path_not_allowed"));
      }
    }
    expect(received()).toEqual([]);
    expect(readFileSync(join(outside, "outside.txt"), "utf8")).toBe("TOP-SECRET");
  });

  it.runIf(isWindows)("denies Windows short names", async (context) => {
    const { call, received, project } = start();
    // Windows can be set up without them.
    if (!existsSync(join(project, "SERVER~1.PEM"))) return context.skip();
    expect(await call("read_file", { path: "SERVER~1.PEM" })).toMatchObject(denial("files", "path_not_allowed"));
    expect(received()).toEqual([]);
  });

  it("notices a folder that becomes a link while the proxy runs", async () => {
    const { call, received, project, outside } = start();
    expect(await call("read_file", { path: "later/outside.txt" })).not.toMatchObject({ error: { code: -31001 } });
    linkFolder(outside, join(project, "later"));
    expect(await call("read_file", { path: "later/outside.txt" })).toMatchObject(denial("files", "path_not_allowed"));
    expect(received()).toHaveLength(1);
  });
});

describe("other rules", () => {
  it("url_allowlist checks the host", async () => {
    const { call, received } = start();
    for (const url of ["https://docs.github.com/en?x=1", "http://a.b.example.com:8080/"]) expect(text(await call("fetch", { url }))).toBe(`fetched ${url}`);
    for (const url of ["https://evil.com/docs.github.com", "https://docs.github.com@evil.com", "https://docs.github.com.evil.com", "https://example.com", "file:///etc/passwd", "https:\\\\docs.github.com"]) {
      expect(await call("fetch", { url }), url).toMatchObject(denial("fetch", "url_not_allowed"));
    }
    expect(received()).toHaveLength(2);
  });

  it("block_secrets finds a secret anywhere in the arguments, and never repeats it", async () => {
    const { call, received, proxy } = start();
    expect(text(await call("send", { text: "hello", id: 5 }))).toBe("sent");
    for (const args of [{ text: `key: ${keys.github}` }, { id: keys.anthropic }, { a: [{ [keys.stripe]: 1 }] }, { body: JSON.stringify({ k: keys.aws }) }]) {
      expect(await call("send", args)).toMatchObject(denial("send", "secret_in_arguments"));
    }
    expect(received()).toHaveLength(1);
    await proxy.close();
    for (const key of [keys.github, keys.anthropic, keys.stripe, keys.aws]) expect(proxy.stdout + proxy.stderr).not.toContain(key);
  });

  it("the strictest rule wins, and match.args narrows a rule", async () => {
    const { call, received } = start();
    expect(text(await call("send", { environment: "dev" }))).toBe("sent");
    for (const args of [{ environment: "production" }, { Environment: "production" }]) expect(await call("send", args)).toMatchObject(denial("send-prod", "denied_by_rule"));
    expect(await call("send", { environment: ["production"] })).toMatchObject(denial("send-prod", "invalid_argument"));
    expect(await call("other", {})).toMatchObject({ error: { data: { rule_id: "default", reason: "no_matching_rule" } } });
    expect(received()).toHaveLength(1);
  });

  it("strict-readonly is enforced", async () => {
    const { call, received, users } = start(["--preset", "strict-readonly"]);
    const before = users();
    expect(text(await call("query", { sql: "SELECT count(*) AS n FROM users" }))).toEqual([{ n: 2 }]);
    expect(text(await call("read_file", { path: "notes.txt" }))).toBe("safe notes");
    expect(await call("query", { sql: "DELETE FROM users" })).toMatchObject(denial("strict-readonly/sql", "sql_not_read_only"));
    expect(await call("read_file", { path: ".env" })).toMatchObject(denial("strict-readonly/files", "path_not_allowed"));
    expect(await call("find_and_delete", {})).toMatchObject(denial("strict-readonly/write-names", "denied_by_rule"));
    expect(await call("write_file", { path: "x", content: "x" })).toMatchObject(denial("strict-readonly/write-names", "denied_by_rule"));
    expect(received()).toHaveLength(2);
    expect(users()).toEqual(before);
  });

  it("dev-safe is enforced once its approval rule is replaced", async () => {
    const { call, received } = start(`version: "1"\nextends: dev-safe\nrules: [{ id: dev-safe/destructive, match: { tools: ["*delete*"] }, action: deny }]\n`);
    expect(text(await call("send", {}))).toBe("sent");
    expect(await call("delete_repo", {})).toMatchObject(denial("dev-safe/destructive", "denied_by_rule"));
    expect(await call("query", { sql: "DELETE FROM users" })).toMatchObject(denial("dev-safe/sql", "sql_not_read_only"));
    expect(received()).toHaveLength(1);
  });
});

it("dev-safe keeps Desktop Commander's file tools in the project", async () => {
  const { call, received, project, outside } = start(["--preset", "dev-safe"]);
  for (const [name, args] of [
    ["edit_block", { file_path: join(outside, "outside.txt"), old_string: "TOP", new_string: "x" }],
    ["edit_block", { file_path: ".env", old_string: "TOP", new_string: "x" }],
    ["write_pdf", { path: "a.pdf", outputPath: join(outside, "b.pdf"), content: "x" }],
    ["start_search", { path: outside, pattern: "TOP", searchType: "content" }],
  ] as const) {
    expect(await call(name, args), name).toMatchObject(denial("dev-safe/files", "path_not_allowed"));
  }
  expect(received()).toEqual([]);

  const inside = { file_path: join(project, "notes.txt"), old_string: "safe", new_string: "x" };
  expect(text(await call("edit_block", inside))).toEqual({ ran: inside });
  expect(received()).toHaveLength(1);
});
