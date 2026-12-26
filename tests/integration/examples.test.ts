// The policies in examples/policies, unchanged, in front of a real server. The README shows the same files.
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import sqlite from "node-sqlite3-wasm";
import { afterEach, describe, expect, it } from "vitest";
import { runFolder } from "../../src/approval/gate.js";
import { keys } from "../fixtures/fakes.js";
import { ProxyProcess, tempDir, until } from "./harness.js";

const SERVER = resolve("tests/fixtures/sqlite-server.mjs");
const POLICIES = resolve("examples/policies");

// Windows cannot delete a folder while a process runs in it.
const running: ProxyProcess[] = [];
afterEach(async () => void (await Promise.all(running.splice(0).map((proxy) => proxy.close()))));

function start(policy: string) {
  const outside = tempDir();
  const project = join(outside, "project");
  mkdirSync(join(project, ".ssh"), { recursive: true });
  copyFileSync(join(POLICIES, policy), join(project, "policy.yaml"));
  const database = join(outside, "data.db");
  const db = new sqlite.Database(database);
  db.exec("CREATE TABLE customers (id INTEGER, name TEXT, email TEXT, phone TEXT, ssn TEXT)");
  db.exec("INSERT INTO customers VALUES (1, 'Ana', 'ana@example.com', '+1 (415) 555-0132', '123-45-6789')");
  db.close();
  const record = join(outside, "received");
  writeFileSync(record, "");
  const proxy = new ProxyProcess([process.execPath, SERVER, database, record], ["--policy", join(project, "policy.yaml")], { cwd: project });
  running.push(proxy);
  let id = 0;
  return {
    proxy,
    project,
    outside,
    /** The answer's text, or why the call was denied. */
    call: async (name: string, args: object = {}): Promise<string> => {
      const { result, error } = await proxy.request(++id, "tools/call", { name, arguments: args });
      return error ? `${error.data.rule_id}: ${error.data.reason}` : result.content[0].text;
    },
    /** The names of the tools that the server was asked to run. */
    ran: () => readFileSync(record, "utf8").split("\n").slice(0, -1).map((line) => JSON.parse(line).params.name),
  };
}

it("1. database.yaml: only reads, with personal data masked", async () => {
  const { call, ran } = start("database.yaml");
  const row = '[{"id":1,"name":"Ana","email":"[REDACTED:EMAIL]","phone":"[REDACTED:PHONE]","ssn":"[REDACTED:SSN]"}]';
  expect(await call("execute_sql", { sql: "SELECT * FROM customers" })).toBe(row);
  expect(await call("query", { sql: "SELECT count(*) AS n FROM customers" })).toBe('[{"n":1}]');
  expect(await call("search_objects", { pattern: "cust%" })).toBe('{"ran":{"pattern":"cust%"}}');
  const passed = ran().length;

  for (const sql of ["DELETE FROM customers", "SELECT 1; DROP TABLE customers", "/* SELECT */ DELETE FROM customers", "wItH x AS (SELECT 1) dElEtE FROM customers"]) {
    expect(await call("execute_sql", { sql }), sql).toMatch(/^read-only-sql: sql_not_/);
  }
  expect(await call("EXECUTE_SQL", { SQL: "DELETE FROM customers" })).toBe("read-only-sql: sql_not_read_only");
  expect(await call("execute_sql", { sql: "SELECT 1", query: "DELETE FROM customers" })).toBe("read-only-sql: sql_not_read_only");
  // DBHub's tool for MongoDB and Redis, which has no SQL to check.
  expect(await call("execute_command", { command: "FLUSHALL" })).toBe("default: no_matching_rule");
  expect(ran()).toHaveLength(passed);
  expect(await call("execute_sql", { sql: "SELECT count(*) AS n FROM customers" })).toBe('[{"n":1}]');
});

it("2. files.yaml: only the project, never its secret files, and keys are masked", async () => {
  const { call, ran, project, outside } = start("files.yaml");
  for (const [path, text] of [
    ["notes.txt", "Opening hours: 9 to 17"],
    ["debug.log", `token ${keys.github} for ${keys.aws}`],
    [".env", "SECRET"],
    ["server.pem", "SECRET"],
    ["tls.key", "SECRET"],
    [".ssh/id_ed25519", "SECRET"],
    ["../outside.txt", "SECRET"],
  ] as const) {
    writeFileSync(join(project, path), text);
  }
  expect(await call("read_file", { path: "notes.txt" })).toBe('"Opening hours: 9 to 17"');
  expect(await call("read_file", { path: join(project, "debug.log") })).toBe('"token [REDACTED:GITHUB_TOKEN] for [REDACTED:AWS_KEY]"');
  expect(await call("write_file", { path: "new.txt", content: "hello" })).toBe('"done"');
  expect(readFileSync(join(project, "new.txt"), "utf8")).toBe("hello");
  const passed = ran().length;

  for (const path of [".env", ".ENV", "%2eenv", ".env.local", "server.pem", "tls.key", ".ssh/id_ed25519", ".aws/credentials", "../outside.txt", join(outside, "outside.txt"), "src/../../outside.txt", "~/.ssh/id_rsa", "policy.yaml"]) {
    expect(await call("read_file", { path }), path).toBe("project-only: path_not_allowed");
    expect(await call("write_file", { path, content: "x" }), path).toBe("project-only: path_not_allowed");
  }
  expect(await call("read_multiple_files", { paths: ["notes.txt", ".env"] })).toBe("project-only: path_not_allowed");
  expect(await call("move_file", { source: ".env", destination: "notes2.txt" })).toBe("project-only: path_not_allowed");
  expect(await call("delete_file", { path: ".env" })).toBe("project-only: path_not_allowed");
  expect(await call("run_command", { command: "cat .env" })).toBe("default: no_matching_rule");
  expect(ran()).toHaveLength(passed);
  // Inside the project, deleting waits for a person.
  await decide(call("delete_file", { path: "new.txt" }), "/reject", "ask-before-deleting: approval_rejected");
  expect(ran()).toHaveLength(passed);
});

/** Waits until the call is held, decides it as "mcp-breakwater approve" does, and checks its answer. */
async function decide(answer: Promise<string>, path: "/approve" | "/reject", expected: string) {
  const held = () => {
    try {
      const [file] = readdirSync(runFolder());
      return file && JSON.parse(readFileSync(join(runFolder(), file), "utf8"));
    } catch {
      return undefined; // Not there yet, or being written.
    }
  };
  const { port, token } = await until(held, "a held call");
  const { status } = await fetch(`http://127.0.0.1:${port}${path}`, { method: "POST", headers: { authorization: `Bearer ${token}` } });
  expect(status).toBe(200);
  expect(await answer).toBe(expected);
}

it("3. saas-approval.yaml: reads pass, and everything else waits for a person", async () => {
  const { proxy, call, ran } = start("saas-approval.yaml");
  const reads = ["get_file_contents", "list_issues", "search_code", "issue_read", "pull_request_read", "slack_get_channel_history", "conversations_history"];
  for (const name of reads) expect(await call(name, { id: 1 }), name).toBe('{"ran":{"id":1}}');
  expect(ran()).toEqual(reads);

  await decide(call("merge_pull_request", { pullNumber: 7 }), "/approve", '{"ran":{"pullNumber":7}}');
  expect(ran()).toEqual([...reads, "merge_pull_request"]);
  // The approval was for one call. The last ones have names that nobody listed, or that look harmless.
  for (const name of ["merge_pull_request", "Delete_Repository", "slack_post_message", "conversations_add_message", "save_issue", "issue_write", "usergroups_me"]) {
    await decide(call(name), "/reject", "default: approval_rejected");
  }
  // Nobody answers, and the client goes away.
  const last = call("delete_file");
  await until(() => readdirSync(runFolder()).length > 0, "a held call");
  await proxy.close();
  expect(await last).toBe("default: approval_unavailable");
  expect(ran()).toEqual([...reads, "merge_pull_request"]);
});

it("4. web.yaml: only known sites, and no secrets in what is sent", async () => {
  const { call, ran } = start("web.yaml");
  expect(await call("fetch", { url: "https://docs.github.com/en/rest?page=2", max_length: 5000 })).toBe('"fetched https://docs.github.com/en/rest?page=2"');
  expect(await call("browser_navigate", { url: "https://peps.python.org/pep-0008/" })).toBe('{"ran":{"url":"https://peps.python.org/pep-0008/"}}');
  const passed = ran().length;

  for (const url of [
    "https://evil.example/?q=data",
    "https://docs.github.com.evil.example/",
    "https://docs.github.com@evil.example/",
    "https://evil.example\\@docs.github.com/",
    "https://evilpython.org/",
    "https://%64ocs.github.com/",
    "http://169.254.169.254/latest/meta-data/",
    "file:///etc/passwd",
  ]) {
    expect(await call("fetch", { url }), url).toBe("known-sites: url_not_allowed");
    expect(await call("browser_navigate", { url }), url).toBe("known-sites: url_not_allowed");
  }
  for (const key of [keys.github, keys.aws, keys.stripe, keys.anthropic]) {
    expect(await call("fetch", { url: `https://docs.github.com/search?q=${key}` })).toBe("known-sites: secret_in_arguments");
    expect(await call("fetch", { url: "https://docs.github.com/", headers: { "x-note": [key] } })).toBe("known-sites: secret_in_arguments");
  }
  expect(await call("browser_type", { text: "data" })).toBe("default: no_matching_rule");
  expect(ran()).toHaveLength(passed);
});

it("5. observe.yaml: nothing changes, and the log shows what would, without personal data", async () => {
  const { proxy, call, ran } = start("observe.yaml");
  expect(await call("execute_sql", { sql: "SELECT email, ssn FROM customers" })).toBe('[{"email":"ana@example.com","ssn":"123-45-6789"}]');
  expect(await call("execute_sql", { sql: "DELETE FROM customers WHERE email = 'ana@example.com'" })).toBe('"done"');
  expect(await call("send_invoice", { to: "ana@example.com" })).toBe('{"ran":{"to":"ana@example.com"}}');
  expect(ran()).toHaveLength(3);
  await proxy.close();
  expect(proxy.stderr).toMatch(/observe/);

  const log = readFileSync(join(homedir(), ".mcp-breakwater", "audit.jsonl"), "utf8");
  const lines = log.trim().split("\n").map((line) => JSON.parse(line)).filter(({ mode }) => mode === "observe");
  expect(lines).toMatchObject([
    { tool: "execute_sql", action: "allow", rule_id: "strict-readonly/sql", redactions_count: 2 },
    { tool: "execute_sql", action: "would_deny", rule_id: "strict-readonly/sql", redactions_count: 0 },
    { tool: "send_invoice", action: "would_deny", rule_id: "default", redactions_count: 1 },
  ]);
  for (const { args_sha256 } of lines) expect(args_sha256).toMatch(/^[0-9a-f]{64}$/);
  expect(log).not.toMatch(/ana|123-45|DELETE/);
});

it("6. billing.yaml: no way to move money, and card numbers and customers are masked", async () => {
  const { call, ran } = start("billing.yaml");
  const charge = { customer: "cus_NffrFeUfNV2Hib", email: "ana@example.com", card: "4242 4242 4242 4242", amount: 4200, id: "ch_3MmlLrLkdIwHu7ix0snN0B15" };
  expect(JSON.parse(await call("stripe_api_read", charge)).ran).toEqual({
    customer: "[REDACTED:CUSTOMER_ID]",
    email: "[REDACTED:EMAIL]",
    card: "[REDACTED:CREDIT_CARD]",
    amount: 4200,
    id: "ch_3MmlLrLkdIwHu7ix0snN0B15",
  });
  expect(await call("stripe_api_write", { path: "/v1/refunds" })).toBe("no-billing-writes: denied_by_rule");
  expect(await call("Stripe_API_Write", { path: "/v1/refunds" })).toBe("no-billing-writes: denied_by_rule");
  for (const name of ["create_refund", "cancel_subscription", "send_money", "transfer_money", "stripe_api_read_and_write"]) {
    expect(await call(name), name).toBe("default: no_matching_rule");
  }
  expect(ran()).toEqual(["stripe_api_read"]);
});

describe("the README", () => {
  const readme = readFileSync("README.md", "utf8").replaceAll("\r\n", "\n");

  it.each(readdirSync(POLICIES))("shows %s as it is", (file) => {
    const text = readFileSync(join(POLICIES, file), "utf8").replaceAll("\r\n", "\n");
    expect(readme).toContain(`(examples/policies/${file})`);
    expect(readme).toContain(`\`\`\`yaml\n${text}\`\`\``);
  });

  it("links only to files that exist", () => {
    for (const [, path] of readme.matchAll(/\]\((?!https?:|#)([^)#]+)/g)) expect(existsSync(path!), path).toBe(true);
  });
});
