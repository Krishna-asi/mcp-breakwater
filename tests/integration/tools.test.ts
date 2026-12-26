// The scripts that PLAYBOOK.md uses, run as a contributor runs them.
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { keys } from "../fixtures/fakes.js";

const dir = mkdtempSync(join(tmpdir(), "breakwater-tools-"));
afterAll(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));

function run(script: string, ...args: string[]) {
  const { status, stdout, stderr } = spawnSync(process.execPath, [join("scripts", script), ...args], { encoding: "utf8" });
  return { status, stdout, stderr };
}

describe("replay", () => {
  const record = join(dir, "record");
  const file = join(dir, "repro.json");
  const reached = () => (existsSync(record) ? readFileSync(record, "utf8").split("\n").filter((line) => line.includes("tools/call")).length : 0);
  function replay(sql: string, ...options: string[]) {
    rmSync(record, { force: true });
    const server = { command: process.execPath, args: [resolve("tests/fixtures/sqlite-server.mjs"), join(dir, "shop.db"), record] };
    writeFileSync(file, JSON.stringify({ server, policy: "policy.yaml", call: { name: "query", arguments: { sql } } }));
    writeFileSync(join(dir, "policy.yaml"), 'version: "1"\nextends: dev-safe\n');
    return run("replay.mjs", file, ...options);
  }

  it("shows the answer through the proxy, and the server's own only with --direct", () => {
    const sql = "SELECT 'jane@example.com' AS email";
    const checked = replay(sql);
    expect(checked).toMatchObject({ status: 0, stdout: expect.stringContaining("[REDACTED:EMAIL]") });
    expect(checked.stdout).not.toContain("jane@example.com");
    expect(reached()).toBe(1);

    expect(replay(sql, "--direct").stdout).toMatch(/\[REDACTED:EMAIL\][\s\S]*Straight to the server[\s\S]*jane@example\.com/);
    expect(reached()).toBe(2);
  });

  it("does not let a blocked call reach the server", () => {
    expect(replay("DROP TABLE customers").stdout).toContain("Blocked by mcp-breakwater rule 'dev-safe/sql'");
    expect(reached()).toBe(0);
  });

  it("shows output that is not JSON, and says when there is no answer", () => {
    const server = { command: process.execPath, args: ["-e", "console.log('Server ready'); setTimeout(() => {}, 200)"] };
    writeFileSync(file, JSON.stringify({ server, policy: "pii-only", call: { name: "x" } }));
    const { status, stdout } = run("replay.mjs", file, "--direct");
    expect(status).toBe(1);
    expect(stdout).toMatch(/not JSON +Server ready/);
    expect(stdout).toMatch(/no answer +the server stopped/);
  });
});

describe("scan", () => {
  it("names the place of each match, but not the whole value, and skips other packages", () => {
    const folder = join(dir, "project");
    mkdirSync(join(folder, "node_modules"), { recursive: true });
    writeFileSync(join(folder, "a.txt"), `safe\ntoken ${keys.github}\njane@example.com\n`);
    writeFileSync(join(folder, "image.bin"), `\0${keys.github}`);
    writeFileSync(join(folder, "node_modules", "b.txt"), keys.github);

    const { status, stdout } = run("scan.mjs", folder);
    expect(status).toBe(0);
    expect(stdout).toContain("[REDACTED:GITHUB_TOKEN]  a.txt:2");
    expect(stdout).toContain("1 files. [REDACTED:GITHUB_TOKEN] 1, [REDACTED:EMAIL] 1");
    expect(stdout).not.toContain(keys.github);
    expect(run("scan.mjs", folder, "github_token").stdout).not.toContain("EMAIL");
    expect(run("scan.mjs", folder, "nothing")).toMatchObject({ status: 2, stderr: expect.stringContaining("github_token") });
  });
});
