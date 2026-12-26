// The demo sandbox: its setup runs as users run it, and the official SDK client uses the config it writes.
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import sqlite from "node-sqlite3-wasm";
import { expect, it } from "vitest";
import { tempDir, until } from "./harness.js";

const SETUP = resolve("examples/demo-sandbox/setup.mjs");
const setUp = (folder: string) => spawnSync(process.execPath, [SETUP, folder], { encoding: "utf8" });
// On macOS, the temp folder is behind a link.
const newFolder = () => join(realpathSync(tempDir()), "demo");

/** Calls a tool as a client would that read this config, and returns the text or the error. */
async function open(config: string) {
  const { command, args } = JSON.parse(readFileSync(config, "utf8")).mcpServers.shop;
  const client = new Client({ name: "test", version: "1.0.0" });
  // Another folder than the workspace, because clients differ in where they start servers.
  await client.connect(new StdioClientTransport({ command, args, env: process.env as Record<string, string>, cwd: tempDir(), stderr: "ignore" }));
  const call = async (name: string, args: object): Promise<string> => {
    try {
      const { content } = await client.callTool({ name, arguments: args as Record<string, unknown> });
      return (content as { text: string }[])[0]!.text;
    } catch (error) {
      return String(error);
    }
  };
  return { client, call };
}

it("protects a new workspace in Claude Code and Cursor", { timeout: 60_000 }, async () => {
  // The configs of the user, which must stay as they are.
  const own = join(homedir(), ".cursor", "mcp.json");
  mkdirSync(join(homedir(), ".cursor"), { recursive: true });
  writeFileSync(own, '{"mcpServers":{"mine":{"command":"x"}}}');

  const folder = newFolder();
  const { status, stdout, stderr } = setUp(folder);
  expect({ status, stderr }).toEqual({ status: 0, stderr: "" });
  expect(stdout).toMatch(/without .*ana\.silva@example\.com.*\n +with .*\[REDACTED:EMAIL\].*\[REDACTED:SSN\].*\[REDACTED:CREDIT_CARD\]/);
  expect(stdout).toMatch(/\[REDACTED:STRIPE_KEY\].*\[REDACTED:GITHUB_TOKEN\].*\[REDACTED:AWS_KEY\]/);
  expect(readFileSync(own, "utf8")).toBe('{"mcpServers":{"mine":{"command":"x"}}}');

  for (const config of [".mcp.json", join(".cursor", "mcp.json")]) {
    const { client, call } = await open(join(folder, config));
    const rows = JSON.parse(await call("query", { sql: "SELECT name, email, phone, ssn, card FROM customers" }));
    expect(rows).toHaveLength(8);
    for (const { name, ...personal } of rows) {
      expect(name).toMatch(/^[A-Z][a-z]+ [A-Z][a-z]+$/);
      expect(personal).toEqual({ email: "[REDACTED:EMAIL]", phone: "[REDACTED:PHONE]", ssn: "[REDACTED:SSN]", card: "[REDACTED:CREDIT_CARD]" });
    }
    expect(await call("query", { sql: "DELETE FROM customers" })).toContain("DELETE is not allowed");
    expect(await call("query", { sql: "WITH x AS (SELECT 1) DELETE FROM orders" })).toContain("DELETE is not allowed");
    expect(await call("read_file", { path: join(folder, ".env") })).toContain("Blocked by mcp-breakwater");
    expect(await call("read_file", { path: join(folder, "notes.txt") })).toContain("Opening hours: 9 to 17.");
    expect(await call("query", { sql: "SELECT count(*) AS n FROM orders" })).toBe('[{"n":16}]');
    await client.close();
  }
});

it("holds a deletion until it is approved", { timeout: 60_000 }, async () => {
  const folder = newFolder();
  expect(setUp(folder).status).toBe(0);
  const { client, call } = await open(join(folder, ".mcp.json"));
  const count = () => call("query", { sql: "SELECT count(*) AS n FROM customers" });
  const decide = async (path: string) => {
    const run = join(homedir(), ".mcp-breakwater", "run");
    const channel = await until(() => {
      try {
        return JSON.parse(readFileSync(join(run, readdirSync(run)[0]!), "utf8")) as { port: number; token: string };
      } catch {
        return undefined; // Not there yet, or being written.
      }
    }, "a held call");
    expect(await count()).toBe('[{"n":8}]');
    await fetch(`http://127.0.0.1:${channel.port}${path}`, { method: "POST", headers: { authorization: `Bearer ${channel.token}` } });
  };
  const rejected = call("delete_customer", { id: 8 });
  await decide("/reject");
  expect(await rejected).toContain("the user rejected this call");
  const approved = call("delete_customer", { id: 8 });
  await decide("/approve");
  expect(await approved).toBe("Deleted Hugo Lopez.");
  expect(await count()).toBe('[{"n":7}]');
  await client.close();
});

it("shows in the recording what really happens", { timeout: 60_000 }, () => {
  const folder = newFolder();
  expect(setUp(folder).status).toBe(0);
  // The same commands as in the tape, which prepare.sh maps to these files.
  const programs: Record<string, string> = { agent: resolve("demo/agent.mjs"), "mcp-breakwater": resolve("dist/cli.js") };
  const typed = [...readFileSync("demo/record-demo.tape", "utf8").matchAll(/^Type `(\S+) (.+)`$/gm)];
  const [select, remove, audit] = typed.map(([, program, rest]) => {
    const args = [...rest!.matchAll(/"([^"]+)"|(\S+)/g)].map(([, quoted, plain]) => quoted ?? plain!);
    const { status, stdout, stderr } = spawnSync(process.execPath, [programs[program!]!, ...args], { cwd: folder, encoding: "utf8" });
    expect({ status, stderr }).toEqual({ status: 0, stderr: "" });
    return stdout;
  });
  expect(typed).toHaveLength(3);

  expect(select!.trimEnd().split("\n")).toEqual([
    expect.stringMatching(/^name +email +ssn +stripe_key$/),
    ...["Ana Silva", "Ben Okoro", "Chloe Martin"].map((name) => expect.stringMatching(new RegExp(`^${name} +\\[REDACTED:EMAIL\\] +\\[REDACTED:SSN\\] +\\[REDACTED:STRIPE_KEY\\]$`))),
  ]);
  expect(remove).toMatch(/Blocked by mcp-breakwater rule 'dev-safe\/sql':\nsql: DELETE is not allowed, only SELECT\.\nFix: /);
  const lines = audit!.trimEnd().split("\n");
  expect(lines).toEqual([
    expect.stringMatching(/^TIME/),
    expect.stringMatching(/ allow +query +dev-safe\/sql +9 /),
    expect.stringMatching(/ deny +query +dev-safe\/sql +0 /),
  ]);
  expect(select! + audit!).not.toMatch(/example\.com|987-65|_live_/);
  const db = new sqlite.Database(join(folder, "shop.db"));
  expect(db.all("SELECT name FROM customers WHERE id = 2")).toEqual([{ name: "Ben Okoro" }]);
  db.close();
});

it("starts afresh, but keeps a policy that was changed", { timeout: 60_000 }, () => {
  const folder = newFolder();
  expect(setUp(folder).status).toBe(0);
  const files = readdirSync(folder).sort();
  const policy = join(folder, "policy.yaml");
  writeFileSync(policy, readFileSync(policy, "utf8").replace("extends: dev-safe", "mode: observe\nextends: dev-safe"));
  const { status, stdout } = setUp(folder);
  expect(status).toBe(0);
  expect(stdout).not.toContain("[REDACTED:");
  expect(readdirSync(folder).sort()).toEqual(files);
  expect(readFileSync(policy, "utf8")).toContain("mode: observe");
});

it("does not touch a folder that holds something else", () => {
  const folder = tempDir();
  writeFileSync(join(folder, ".mcp.json"), "{}");
  const { status, stderr } = setUp(folder);
  expect(status).toBe(1);
  expect(stderr).toContain("is not empty");
  expect(readFileSync(join(folder, ".mcp.json"), "utf8")).toBe("{}");
  expect(existsSync(join(folder, "shop.db"))).toBe(false);
});
