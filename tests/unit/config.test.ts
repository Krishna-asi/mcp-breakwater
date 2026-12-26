import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join, parse } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { Config, isOlder } from "../../src/config/edit.js";
import { readFileFolders, writePolicy } from "../../src/config/policy-file.js";
import { loadPolicyFile, loadPreset } from "../../src/policy/load.js";

const dir = realpathSync.native(mkdtempSync(join(tmpdir(), "breakwater-config-")));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

function config(text: string): Config {
  const path = join(dir, "config.json");
  writeFileSync(path, text);
  return new Config(path);
}
const entry = (value: unknown) => config(JSON.stringify({ mcpServers: { a: value } })).servers[0]!;
const NEW = new Map([["b", { command: "node", args: ["cli.js", "--", 'q"\\'] }]]);

describe("editing a config", () => {
  it("changes only the command and args of the named server", () => {
    const before = `\uFEFF{\r
\t"other": 12345678901234567890, "mcpServers": {\r
\t\t"a": { "command": "npx", "args": ["x"] },\r
\t\t"b": {\r
\t\t\t"args": [\r
\t\t\t\t"-y",\r
\t\t\t\t"server"\r
\t\t\t],\r
\t\t\t"env": { "command": "no", "args": 1e3 },\r
\t\t\t"command" : "npx"\r
\t\t}\r
\t}\r
}\r
`;
    const after = before
      .replace('"-y",\r\n\t\t\t\t"server"', String.raw`"cli.js",` + '\r\n\t\t\t\t"--",\r\n\t\t\t\t' + String.raw`"q\"\\"`)
      .replace('"command" : "npx"', '"command" : "node"');
    expect(config(before).withCommands(NEW)).toBe(after);
  });

  it.each([
    ["on one line", '{"mcpServers":{"b":{"command":"x"}}}', '{"mcpServers":{"b":{"command":"node", "args": ["cli.js", "--", "q\\"\\\\"]}}}'],
    [
      "on several lines",
      '{"mcpServers":{"b":{\n    "command": "x",\n    "env": {}\n}}}',
      '{"mcpServers":{"b":{\n    "command": "node",\n    "args": ["cli.js", "--", "q\\"\\\\"],\n    "env": {}\n}}}',
    ],
    ["that are empty", '{"mcpServers":{"b":{"args":[],"command":"x"}}}', '{"mcpServers":{"b":{"args":["cli.js", "--", "q\\"\\\\"],"command":"node"}}}'],
  ])("adds args that are missing, %s", (_, before, after) => {
    expect(config(before).withCommands(NEW)).toBe(after);
  });

  it.each([
    '{"mcpServers":{"b":{"command":"x"}},"mcpServers":{"b":{"command":"y"}}}',
    '{"mcpServers":{"b":{"command":"x","command":"y"}}}',
    '{"mcpServers":{"b":{"command":"x"},"b":{"command":"y"}}}',
  ])("refuses keys that are there twice: %s", (text) => {
    expect(() => config(text).withCommands(NEW)).toThrow("safely");
  });

  it.each(['{"a":1,}', "// hi\n{}", "[]", "null", "{"])("refuses what is not a JSON object: %s", (text) => {
    expect(() => config(text)).toThrow(/is not valid JSON\.\nFix: /);
  });

  it.each(["", "{}", '{"mcpServers":null}', '{"mcpServers":[]}'])("finds no servers in %j", (text) => {
    expect(config(text).servers).toEqual([]);
  });
});

describe("reading a server", () => {
  it.each([
    [{ url: "https://a.com" }, "only stdio"],
    [{ type: "http", command: "x" }, "only stdio"],
    [{ type: "sse", url: "x" }, "only stdio"],
    [{}, "no command"],
    [{ command: "" }, "no command"],
    [{ command: "x", args: "y" }, "not a list"],
    [{ command: "x", args: [1] }, "not a list"],
    ["x", "not an object"],
  ])("does not support %j", (value, reason) => {
    expect(entry(value).unsupported).toContain(reason);
  });

  const original = { command: "npx", args: ["-y", "server", "--", "more"] };
  const tail = ["--policy", "/p.yaml", "--", "npx", ...original.args];
  it.each([
    ["npx", ["-y", "mcp-breakwater", ...tail]],
    ["npx", ["-y", "mcp-breakwater@0.1.0", ...tail]],
    ["cmd", ["/c", "npx", "-y", "mcp-breakwater@latest", ...tail]],
    ["mcp-breakwater", tail],
    ["C:\\npm\\mcp-breakwater.cmd", tail],
    ["node", [join(process.cwd(), "dist", "cli.js"), ...tail]],
    ["node", ["/gone/mcp-breakwater/dist/cli.js", ...tail]],
  ])("sees that it is wrapped: %s %j", (command, args) => {
    expect(entry({ command, args }).wrapped).toMatchObject({ proxyArgs: ["--policy", "/p.yaml"], original });
  });

  it.each([
    ["npx", ["-y", "server", "--", "mcp-breakwater"]],
    ["npx", ["-y", "mcp-breakwater-tools", "--", "x"]],
    ["node", ["/other/dist/cli.js", "--", "x"]],
    ["npx", ["mcp-breakwater", "--"]],
    ["npx", ["mcp-breakwater"]],
    ["npx", ["mcp-breakwater", "audit", "--json"]],
  ])("sees that it is not wrapped: %s %j", (command, args) => {
    expect(entry({ command, args }).wrapped).toBeUndefined();
  });
});

describe("isOlder", () => {
  it.each([
    ["0.1.0", "0.1.1"],
    ["0.1.9", "0.1.10"],
    ["0.9.9", "0.10.0"],
    ["0.10.10", "1.0.0"],
    ["1.0.0-rc.1", "1.0.0"],
    ["1.0.0-rc.1", "1.0.1-beta.1"],
  ])("%s is older than %s, but not the other way round", (older, newer) => {
    expect([isOlder(older, newer), isOlder(newer, older)]).toEqual([true, false]);
  });

  it.each([
    ["1.0.0", "1.0.0"],
    ["1.0.0-a", "1.0.0-b"], // Which one comes first does not matter enough.
    ["latest", "1.0.0"],
    ["^0.1.0", "1.0.0"],
    ["0.1", "1.0.0"],
    ["npm:other@0.1.0", "1.0.0"],
    [undefined, "1.0.0"],
  ])("%s is not older than %s", (version, than) => expect(isOlder(version, than)).toBe(false));
});

describe("the policy file of init", () => {
  const base = join(dir, "project");
  const data = join(dir, "data");
  for (const folder of [base, join(base, "inside"), data]) mkdirSync(folder);
  const write = (text: string) => {
    writeFileSync(join(base, "policy.yaml"), text);
    return loadPolicyFile(join(base, "policy.yaml"));
  };

  it.each(["strict-readonly", "dev-safe", "pii-only"] as const)("means the same as %s", (preset) => {
    const { protected_paths, ...policy } = write(writePolicy(preset, [], base));
    expect(protected_paths).toContain(join(base, "policy.yaml"));
    const { protected_paths: _, ...expected } = loadPreset(preset, base);
    expect(policy).toEqual(expected);
  });

  it.each(["strict-readonly", "dev-safe"] as const)("adds folders to the rules of %s, and changes nothing else", (preset) => {
    const policy = write(writePolicy(preset, [data], base));
    const expected = loadPreset(preset, base);
    const byId = (rules: typeof policy.rules) => [...rules].sort((a, b) => a.id.localeCompare(b.id));
    for (const rule of expected.rules) rule.constraints?.path_jail?.allowed_roots.push(data);
    expect(byId(policy.rules)).toEqual(byId(expected.rules));
  });

  it("allows only the folders of the server if it is in the home folder", () => {
    const text = writePolicy("dev-safe", [data], homedir());
    expect(text).toContain("allowed_roots: [");
    expect(text).not.toContain('"./"');
  });

  it("finds the folders of file servers", () => {
    const args = ["-y", "@modelcontextprotocol/server-filesystem@1.2.3", data, join(base, "inside"), "relative", join(dir, "missing"), data, homedir(), parse(dir).root];
    expect(readFileFolders([{ command: "npx", args }, { command: "npx", args: ["other", base] }], base)).toEqual({
      allowed: [data],
      refused: [realpathSync.native(homedir()), parse(dir).root],
    });
  });
});
