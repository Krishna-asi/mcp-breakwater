// What a user or a model reads when something goes wrong: always what it is about, the reason and a one-line fix.
import { spawnSync } from "node:child_process";
import { chmodSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";
import { CLI, isWindows, MOCK_SERVER, ProxyProcess, tempDir, until } from "./harness.js";

const ONE_LINE = /^(?:Blocked by )?mcp-breakwater[^\n]*: [^\n]+\. Fix: [^\n]+[^.\n]\.$/;

describe("a blocked call", () => {
  const POLICY = `version: "1"
defaults: { action: deny }
rules:
  - { id: sql, match: { tools: [query] }, constraints: { sql_readonly_ast: { arg_field: [sql, statement], dialect: [postgresql, sqlite] } }, action: allow }
  - { id: one-db, match: { tools: [lite] }, constraints: { sql_readonly_ast: { arg_field: sql, dialect: sqlite } }, action: allow }
  - { id: files, match: { tools: [read] }, constraints: { path_jail: { arg_field: path, allowed_roots: ["./"], deny_globs: ["**/.env*"] } }, action: allow }
  - { id: uris, match: { resources: ["file://**"] }, constraints: { path_jail: { allowed_roots: ["./"] } }, action: allow }
  - { id: urls, match: { tools: [fetch] }, constraints: { url_allowlist: { arg_field: url, allowed_domains: [a.com] } }, action: allow }
  - { id: secrets, match: { tools: [send] }, constraints: { block_secrets: true }, action: allow }
  - { id: never, match: { tools: [shell] }, action: deny }
  - { id: args, match: { tools: [pick], args: { Kind: "^x" } }, action: allow }
  - { id: ask, match: { tools: [ask] }, action: require_approval }
`;
  const tool = (name: unknown, args: unknown = {}) => ({ method: "tools/call", params: { name, arguments: args } });
  const S = "hunter2"; // Must never come back.
  const cases: [request: { method: string; params: object }, message: string][] = [
    [tool("query", { sql: `DELETE FROM ${S}` }), "rule 'sql': sql: DELETE is not allowed, only SELECT. Fix: send one SELECT"],
    [tool("query", { STATEMENT: `SELECT 1; SELECT '${S}'` }), "rule 'sql': statement: a semicolon is allowed only at the end. Fix: send one statement"],
    [tool("query", { sql: `SELECT ${S} FROM a WHERE b ILIKE 'x'` }), "sql: the SQL could not be parsed as sqlite. Fix: use SQL that works in all of postgresql, sqlite, or ask the user to set the rule's dialect"],
    [tool("lite", { sql: `SELECT ${S} FROM` }), "sql: the SQL could not be parsed as sqlite. Fix: correct it"],
    [tool("query", { sql: `SELECT 1 -- ${S}` }), "SQL comments are not allowed, not even inside a string. Fix: remove every --"],
    [tool("query", { sql: `SELECT load_extension('${S}')` }), "may have side effects. Fix: leave that function out"],
    [tool("query", { [S]: "SELECT 1" }), "the call has none of the arguments that this rule checks: sql, statement. Fix: send one of them"],
    [tool("query", { sql: [] }), "sql: it is an empty list. Fix: send at least one text"],
    [tool("query", { sql: { a: S } }), "sql: it is not text or a list of texts. Fix: send it as plain text"],
    [tool("read", { path: `../${S}` }), "path: the path is outside the allowed folders. Fix: use a path inside them"],
    [tool("read", { path: `.env.${S}` }), "path: the path matches deny_globs. Fix: leave this file alone"],
    [tool("read", { path: "policy.yaml" }), "path: the path belongs to mcp-breakwater. Fix: leave this file alone"],
    [tool("read", { path: `${S}\n` }), "path: the path contains an invisible character. Fix: remove"],
    [{ method: "resources/read", params: { uri: `file:///${S}` } }, "rule 'uris': uri: the path is outside the allowed folders. Fix: "],
    [{ method: "resources/read", params: { uri: ` ${S}` } }, "mcp-breakwater: uri: it is not a valid URI. Fix: "],
    [tool("fetch", { url: `https://${S}.com` }), "url: the URL's host is not in allowed_domains. Fix: use an allowed site"],
    [tool("fetch", { url: `https://me:${S}@a.com` }), "url: URLs with a user name or password are not allowed. Fix: remove"],
    [tool("send", { text: `AKIA${"HUNTER".repeat(3).slice(0, 16)}` }), "rule 'secrets': the arguments contain a secret, such as an API key or a private key. Fix: leave it out"],
    [tool("shell", { a: S }), "rule 'never': it denies this tool. Fix: do not try again. Only the user can change this rule"],
    [tool("pick", { kind: [S] }), "rule 'args': Kind: it is not text, a number, true or false. Fix: send a single plain value"],
    [tool(S), "mcp-breakwater: no rule allows this tool. Fix: ask the user to add a rule for this tool"],
    [tool(` ${S}`), "mcp-breakwater: name: it is not a valid tool name. Fix: "],
    [tool("read", S), "mcp-breakwater: arguments: it is not an object. Fix: "],
  ];

  it("names the argument, the reason and a fix, and never repeats the call", async () => {
    const folder = tempDir();
    writeFileSync(join(folder, "policy.yaml"), POLICY);
    const proxy = new ProxyProcess([process.execPath, MOCK_SERVER], ["--policy", join(folder, "policy.yaml")], { cwd: folder });
    for (const [i, [request]] of cases.entries()) proxy.write(`${JSON.stringify({ jsonrpc: "2.0", id: i + 1, ...request })}\n`);
    const messages: string[] = [];
    for (const [i, [, expected]] of cases.entries()) {
      const { message } = (await proxy.reply(i + 1)).error;
      messages.push(message);
      expect(message).toContain(expected);
      expect(message).toMatch(ONE_LINE);
    }
    await proxy.close();
    for (const message of messages) expect(proxy.stderr).toContain(`[mcp-breakwater] ${message}\n`);
    expect((proxy.stdout.toString() + proxy.stderr).toLowerCase()).not.toContain(S);
  });

  it("that waited too long says how to approve the next one", async () => {
    const folder = tempDir();
    writeFileSync(join(folder, "policy.yaml"), POLICY.replace("action: deny }", "action: deny, approval_timeout_seconds: 1 }"));
    const proxy = new ProxyProcess([process.execPath, MOCK_SERVER], ["--policy", join(folder, "policy.yaml")], { cwd: folder });
    const { message } = (await proxy.request(1, "tools/call", { name: "ask", arguments: {} })).error;
    expect(message).toMatch(ONE_LINE);
    expect(message).toContain('nobody approved this call in time. Fix: ask the user to run "mcp-breakwater approve"');
    await proxy.close();
  });

  it.each([
    ["{", "message is not valid JSON. Fix: send one complete JSON object"],
    ["[]", "batch messages are not supported. Fix: "],
    ['{"jsonrpc":"2.0","id":1,"method":"a","method":"b"}', "message has duplicate object keys. Fix: "],
    ['{"jsonrpc":"2.0","id":1,"Method":"a"}', "message has a protocol key with unexpected letter case. Fix: "],
    ['{"id":1,"method":"a"}', 'jsonrpc must be "2.0". Fix: add "jsonrpc": "2.0"'],
    ['{"jsonrpc":"2.0","id":1}', "message is not a request, notification or response. Fix: "],
  ])("in a message that cannot be read says so: %s", async (line, expected) => {
    const proxy = new ProxyProcess([process.execPath, MOCK_SERVER]);
    proxy.write(`${line}\n`);
    await proxy.close();
    const { message } = proxy.messages()[0].error;
    expect(message).toContain(expected);
    expect(message).toMatch(ONE_LINE);
  });
});

/** Runs the CLI without a terminal, and returns what it prints. */
function run(args: string[], options: { cwd?: string; before?: string[] } = {}) {
  const { status, stdout, stderr } = spawnSync(process.execPath, [...(options.before ?? []), CLI, ...args], {
    encoding: "utf8",
    cwd: options.cwd ?? tempDir(),
    input: "",
  });
  return { status, stdout, stderr };
}
const problem = (reason: string, fix: string) => `[mcp-breakwater] ${reason}.\n[mcp-breakwater] Fix: ${fix}.\n`;

describe("a mistake on the command line", () => {
  const PROXY = "--policy, --preset, --mode, --help, --version";
  const AUDIT = "--tail, --blocked, --redacted, --json, --policy, --help";
  it.each<[args: string[], reason: string, fix: string]>([
    [["dcotor"], 'Unknown command "dcotor"', "use one of init, wrap, doctor, approve, audit. To run a server, put -- before its command"],
    [["npx", "-y", "server"], 'Unknown command "npx"', "use one of init, wrap, doctor, approve, audit. To run a server, put -- before its command"],
    [["--polcy", "x", "--", "node"], 'Unknown option "--polcy"', `use one of ${PROXY}`],
    [["-p", "x", "--", "node"], 'Unknown option "-p"', `use one of ${PROXY}`],
    [["--policy", "--", "node"], "--policy has no value", "add one after it, as in --policy <value>"],
    [["--policy", "--mode", "observe", "--", "node"], "--policy has no value", "add one after it, as in --policy <value>"],
    [["--policy", "my", "policy.yaml", "--", "node"], 'Unexpected "policy.yaml"', "put -- before the server's command, and quotes around a value with spaces"],
    [["--preset", "dev-safe", "--preset", "dev-safe", "--", "node"], "--preset is given more than once", "keep one"],
    [["--preset", "dev-safe"], "No server command given", "add it after --, for example: mcp-breakwater --preset dev-safe -- node server.js"],
    [[], "No server command given", "add it after --, for example: mcp-breakwater --preset dev-safe -- node server.js"],
    [["--", "node"], "No policy given", "add --policy <file>, or --preset with one of strict-readonly, dev-safe, pii-only"],
    [["--mode", "off", "--preset", "dev-safe", "--", "node"], 'Unknown mode "off"', "use one of enforce, observe"],
    [["audit", "--last", "5"], 'Unknown option "--last"', `use one of ${AUDIT}`],
    [["audit", "--json=yes"], "--json takes no value", "write only --json"],
    [["audit", "--tail", "-5"], "--tail has no value", "add one after it, as in --tail <value>"],
    [["audit", "--tail", "x"], '--tail must be a whole number above 0, not "x"', "use a number, such as --tail 20"],
    [["init", "here"], 'Unexpected "here"', "remove it, or use one of --client, --config, --yes, --help, --preset"],
    [["approve", "all"], '"approve" takes no options', "run mcp-breakwater approve"],
    [["approve"], '"approve" needs a terminal', "run mcp-breakwater approve in a terminal window of its own"],
  ])("%j", (args, reason, fix) => {
    expect(run(args)).toEqual({ status: 2, stdout: "", stderr: problem(reason, fix) });
  });
});

describe("a server that does not run", () => {
  const start = (...command: string[]) => run(["--preset", "pii-only", "--", ...command]);

  it("because there is no such command", () => {
    const fix = `check the spelling, or use the full path${isWindows ? ", or put ./ before the name of a file in this folder" : ""}. Desktop apps may not see the PATH of your terminal`;
    expect(start("no-such-command")).toEqual({ status: 1, stdout: "", stderr: problem('Could not start "no-such-command" (ENOENT)', fix) });
  });

  // Windows decides by the name of a file whether it can run.
  it.skipIf(isWindows)("because its file is not executable", () => {
    const file = join(tempDir(), "server.sh");
    writeFileSync(file, "#!/bin/sh\n");
    chmodSync(file, 0o644);
    const fix = "make the file executable, or start it with its program, such as node server.js";
    expect(start(file)).toEqual({ status: 1, stdout: "", stderr: problem(`Could not start "${file}" (EACCES)`, fix) });
  });

  it("because it stops by itself", async () => {
    const proxy = new ProxyProcess([process.execPath, "-e", "setTimeout(() => process.exit(3), 300)"]);
    expect(await proxy.exit).toBe(3);
    expect(proxy.stderr).toContain("[mcp-breakwater] The server stopped with exit code 3. Fix: run its command without mcp-breakwater to see why.\n");
  });

  it("is not reported when the client ends it", async () => {
    const proxy = new ProxyProcess([process.execPath, "-e", "process.stdin.resume().on('end', () => process.exit(3)); console.error('up')"]);
    await until(() => proxy.stderr.includes("up"), "the server");
    expect(await proxy.close()).toBe(3);
    expect(proxy.stderr).not.toContain("The server stopped");
  });

  it("because Node is too old", () => {
    // Pretends to be an older version, because the tests need a newer one.
    const old = join(tempDir(), "old.mjs");
    writeFileSync(old, 'Object.defineProperty(process, "versions", { value: { ...process.versions, node: "18.20.8" } });');
    const { status, stdout, stderr } = run(["--version"], { before: ["--import", pathToFileURL(old).href] });
    expect({ status, stdout, stderr }).toEqual({ status: 2, stdout: "", stderr: problem("Node.js 18.20.8 is too old", "install Node.js 20 or later") });
  });
});

describe("a problem while the proxy runs", () => {
  it("names the fix when the server writes something else to stdout", async () => {
    const proxy = new ProxyProcess([process.execPath, "-e", "console.log('ready'); process.stdin.resume()"]);
    await until(() => proxy.stderr.includes("Dropped"), "the server's output to be dropped");
    await proxy.close();
    expect(proxy.stderr).toMatch(/Dropped 5 bytes from the server's stdout: not valid JSON\. Fix: make the server write its logs to stderr\./);
  });

  it("names the setting when a message is too large", async () => {
    const folder = tempDir();
    writeFileSync(join(folder, "policy.yaml"), 'version: "1"\ndefaults: { max_message_bytes: 1024 }\n');
    const proxy = new ProxyProcess([process.execPath, MOCK_SERVER], ["--policy", join(folder, "policy.yaml")]);
    proxy.write(`"${"x".repeat(2_000)}"\n`);
    expect(await proxy.exit).toBe(1);
    expect(proxy.stderr).toContain("message is larger than 1024 bytes. Fix: ask for less data at once, or raise defaults.max_message_bytes in the policy.");
  });
});
