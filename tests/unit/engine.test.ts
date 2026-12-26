import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { keys, random } from "../fixtures/fakes.js";
import { withTimeLimit } from "../../src/guards/limit.js";
import { decide } from "../../src/policy/engine.js";
import { loadPolicyFile, loadPreset } from "../../src/policy/load.js";

const dir = mkdtempSync(join(tmpdir(), "breakwater-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

interface TestRule {
  match: object;
  action: string;
  constraints?: object;
}
/** Decides with rules named r0, r1 and so on. */
function decider(rules: TestRule[], action = "deny") {
  const file = join(dir, "policy.yaml");
  writeFileSync(file, JSON.stringify({ version: "1", defaults: { action }, rules: rules.map((rule, i) => ({ id: `r${i}`, ...rule })) }));
  const policy = loadPolicyFile(file);
  const brief = (method: string, params: unknown) => {
    const decision = decide(policy, { method, params })!;
    return [decision.action, decision.rule_id, ...("reason" in decision ? [decision.reason] : [])].join(" ");
  };
  return {
    call: (name: unknown, args?: unknown) => brief("tools/call", { name, arguments: args }),
    read: (uri: unknown) => brief("resources/read", { uri }),
    raw: brief,
  };
}
const tools = (...names: string[]) => ({ tools: names });

describe("rules", () => {
  it.each([[["allow", "deny", "require_approval"]], [["require_approval", "deny", "allow"]], [["deny", "allow", "require_approval"]]])("the strictest wins in the order %j", (actions) => {
    const rules = actions.map((action) => ({ match: tools("x"), action }));
    expect(decider(rules).call("x")).toBe(`deny r${actions.indexOf("deny")} denied_by_rule`);
    const milder = rules.filter(({ action }) => action !== "deny");
    expect(decider(milder).call("x")).toBe(`require_approval r${milder.findIndex(({ action }) => action === "require_approval")}`);
  });

  it("a failed constraint denies, whatever another rule allows", () => {
    const { call } = decider([
      { match: tools("*"), action: "allow" },
      { match: tools("x"), action: "require_approval", constraints: { block_secrets: true, url_allowlist: { arg_field: "url", allowed_domains: ["a.com"] } } },
    ]);
    expect(call("x", { url: "https://b.com" })).toBe("deny r1 url_not_allowed");
    expect(call("x", { url: "https://a.com" })).toBe("require_approval r1");
    expect(call("y")).toBe("allow r0");
  });

  it("the default applies when nothing matches", () => {
    const rules = [{ match: tools("x"), action: "allow" }];
    expect(decider(rules).call("y")).toBe("deny default no_matching_rule");
    expect(decider(rules, "allow").call("y")).toBe("allow default");
    expect(decider(rules, "require_approval").call("y")).toBe("require_approval default");
  });

  it("cover only tool calls and resource reads", () => {
    expect(decide(loadPreset("strict-readonly"), { method: "tools/list" })).toBeUndefined();
    expect(decide(loadPreset("strict-readonly"), { id: 1, result: {} })).toBeUndefined();
  });

  it("match names ignoring case, and refuse names that only look different", () => {
    const { call, raw } = decider([{ match: tools("delete_*"), action: "deny" }], "allow");
    for (const name of ["delete_x", "DELETE_x", "delete_"]) expect(call(name)).toBe("deny r0 denied_by_rule");
    for (const name of [" delete_x", "delete_x\n", "dele\u200bte_x", "\0delete_x", 5, null, ["delete_x"]]) expect(call(name)).toBe("deny default invalid_request");
    for (const params of [undefined, null, [], "x"]) expect(raw("tools/call", params)).toBe("deny default invalid_request");
    for (const args of [[], "x", 5]) expect(call("x", args)).toBe("deny default invalid_request");
    for (const args of [undefined, null, {}]) expect(call("undelete_x", args)).toBe("allow default");
  });
});

describe("match.args", () => {
  const { call } = decider([{ match: { tools: ["x"], args: { env: "^prod", count: "^[0-9]{3}$" } }, action: "deny" }], "allow");
  it("needs every argument to match", () => {
    expect(call("x", { env: "production", count: 100 })).toBe("deny r0 denied_by_rule");
    expect(call("x", { ENV: "prod", Count: "100" })).toBe("deny r0 denied_by_rule");
    for (const args of [{ env: "dev", count: 100 }, { env: "prod", count: 5 }, { env: "prod" }, { env: null }, {}]) expect(call("x", args)).toBe("allow default");
  });
  it("denies what it cannot compare", () => {
    for (const env of [["prod"], { a: "prod" }, '["prod"]', '"prod"']) expect(call("x", { env })).toBe("deny r0 invalid_argument");
  });
  it("is not fooled by names that every object has", () => {
    const { call } = decider([{ match: { tools: ["x"], args: { constructor: "." } }, action: "allow" }]);
    expect(call("x", {})).toBe("deny default no_matching_rule");
    expect(call("x", { constructor: "a" })).toBe("allow r0");
  });
});

describe("arg_field", () => {
  const { call } = decider([{ match: tools("x"), action: "allow", constraints: { url_allowlist: { arg_field: ["url", "urls", "toString"], allowed_domains: ["a.com"] } } }]);
  const ok = "https://a.com";
  it("checks every listed argument that is there", () => {
    for (const args of [{ url: ok }, { urls: [ok, ok] }, { URL: ok, other: 1 }]) expect(call("x", args)).toBe("allow r0");
    for (const args of [{ url: ok, urls: "http://b.com" }, { urls: [ok, "http://b.com"] }, { url: ok, Urls: ["x"] }]) expect(call("x", args)).toBe("deny r0 url_not_allowed");
  });
  it("denies missing and other values", () => {
    for (const args of [{}, undefined, { link: ok }, { urls: [] }]) expect(call("x", args)).toBe("deny r0 missing_argument");
    for (const url of [null, 5, true, { url: ok }, [ok, 5], [[ok]], `["${ok}"]`, `"${ok}"`]) expect(call("x", { url })).toBe("deny r0 invalid_argument");
  });
});

it("arg_field and match.args ignore case in the policy too", () => {
  const { call } = decider([{ match: { tools: ["readFile"], args: { Env: "." } }, action: "allow", constraints: { url_allowlist: { arg_field: "pageUrl", allowed_domains: ["a.com"] } } }]);
  expect(call("READFILE", { env: "x", pageurl: "https://a.com" })).toBe("allow r0");
  expect(call("readFile", { Env: "x", pageUrl: "https://b.com" })).toBe("deny r0 url_not_allowed");
});

it("block_secrets denies secrets, but not personal data or random IDs", () => {
  const { call } = decider([{ match: tools("x"), action: "allow", constraints: { block_secrets: true } }]);
  expect(call("x", { a: [{ b: `x ${keys.github}` }] })).toBe("deny r0 secret_in_arguments");
  expect(call("x", { url: keys.stripe })).toBe("deny r0 secret_in_arguments");
  expect(call("x", { to: "jane@example.com", session: random("id", 40) })).toBe("allow r0");
});

it("a policy without rules does not look at the message", () => {
  expect(decide(loadPreset("pii-only"), { method: "tools/call", params: {} })).toEqual({ action: "allow", rule_id: "default" });
});

describe("resources", () => {
  it("matches a URI however it is written", () => {
    const { read } = decider([{ match: { resources: ["file://**", "db://prod/**"] }, action: "deny" }], "allow");
    for (const uri of ["file:///x", "FILE:///x", "file:/x", "file:x", "file:\\x", "db://prod/x", "db://dev/../prod/x".replace("dev/../", ""), "DB://PROD/x"]) expect(read(uri), uri).toBe("deny r0 denied_by_rule");
    expect(read("db://dev/x")).toBe("allow default");
    for (const uri of [" file:///x", "fi\nle:///x", "file:///a b", 5, undefined]) expect(read(uri)).toBe("deny default invalid_request");
  });
  it("allows a URI only if every reading of it matches", () => {
    const { read } = decider([{ match: { resources: ["db://x/public/**"] }, action: "allow" }]);
    expect(read("db://x/public/a")).toBe("allow r0");
    expect(read("db://x/public/../private/a")).toBe("deny default no_matching_rule");
    expect(read("db://x/public/%2e%2e/private/a")).toBe("deny default no_matching_rule");
  });
});

it("denies when a check fails or takes too long", () => {
  const { call } = decider([{ match: { tools: ["x"], args: { a: "^(a+)+$" } }, action: "deny" }], "allow");
  expect(call("x", { a: `${"a".repeat(50)}!` })).toBe("deny r0 check_failed");
  expect(call("x", { a: "b" })).toBe("allow default");
  expect(withTimeLimit(() => 5)).toBe(5);
  expect(() => withTimeLimit(() => { for (;;); }, 50)).toThrow(/timed out/);
});

describe("the presets and Desktop Commander's file tools", () => {
  const act = (preset: "dev-safe" | "strict-readonly" | "pii-only", name: string, args: object) => {
    const decision = decide(loadPreset(preset, dir), { method: "tools/call", params: { name, arguments: args } })!;
    return [decision.action, decision.rule_id, ...("reason" in decision ? [decision.reason] : [])].join(" ");
  };
  const edit = { old_string: "a", new_string: "b" };

  it("dev-safe lets them work in the project", () => {
    expect(act("dev-safe", "edit_block", { file_path: join(dir, "a.txt"), ...edit })).toBe("allow dev-safe/files");
    expect(act("dev-safe", "start_search", { path: dir, pattern: "TODO", searchType: "content" })).toBe("allow dev-safe/files");
    // It can name more files inside "content" and "options", where no rule can check them.
    expect(act("dev-safe", "write_pdf", { path: join(dir, "a.pdf"), content: "# Hi" })).toBe("require_approval dev-safe/hidden-paths");
    // These name a search, not a path.
    expect(act("dev-safe", "get_more_search_results", { sessionId: "1" })).toBe("allow default");
  });

  it.each([
    ["edit_block", { file_path: "../a.txt", ...edit }],
    ["edit_block", { file_path: "/etc/hosts", ...edit }],
    ["edit_block", { FILE_PATH: "src/%2e%2e/%2e%2e/a.txt", ...edit }],
    ["edit_block", { file_path: ".env", ...edit }],
    ["EDIT_BLOCK", { file_path: "~/.ssh/config", ...edit }],
    ["edit_block", edit],
    ["start_search", { path: "/", pattern: "x" }],
    ["start_search", { path: "src/../..", pattern: "x" }],
    ["start_search", { path: ".ssh/x", pattern: "x" }],
    ["start_search", { pattern: "x" }],
    ["write_pdf", { path: "../a.pdf", content: "x" }],
    ["write_pdf", { path: "a.pdf", content: "x", outputPath: "../b.pdf" }],
    ["write_pdf", { path: "a.pdf", content: "x", outputpath: "/tmp/b.pdf" }],
  ])("dev-safe denies %s %j", (name, args) => expect(act("dev-safe", name, args)).toMatch(/^deny dev-safe\/files /));

  it("strict-readonly allows none of them, and pii-only all", () => {
    for (const [name, args] of [["edit_block", { file_path: "a.txt" }], ["write_pdf", { path: "a.pdf" }], ["start_search", { path: "." }]] as const) {
      expect(act("strict-readonly", name, args)).toMatch(/^deny /);
      expect(act("pii-only", name, args)).toBe("allow default");
    }
  });
});
