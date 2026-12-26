import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, parse, resolve } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { loadPolicyFile, loadPreset } from "../../src/policy/load.js";
import { DETECTORS, PRESET_NAMES } from "../../src/policy/schema.js";

const dir = mkdtempSync(join(tmpdir(), "breakwater-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

/** Loads a policy from a real file. */
function load(text: string) {
  const file = join(dir, "policy.yaml");
  writeFileSync(file, `version: "1"\n${text}`);
  return loadPolicyFile(file);
}

const rule = (id: string, constraints: string, match = "tools: [x]") =>
  `rules:\n  - id: ${id}\n    match: { ${match} }\n    constraints: ${constraints}\n    action: allow\n`;
const constraintsOf = (text: string) => load(text).rules[0]!.constraints!;

describe("a policy file", () => {
  it("is safe when it sets nothing", () => {
    expect(load("")).toEqual({
      mode: "enforce",
      defaults: {
        action: "deny",
        on_error: "deny",
        approval_timeout_seconds: 30,
        audit_log: join(homedir(), ".mcp-breakwater", "audit.jsonl"),
        max_message_bytes: 10 * 1024 * 1024,
      },
      egress_redaction: { enabled: true, detectors: [...DETECTORS], custom_patterns: [] },
      rules: [],
      protected_paths: [join(homedir(), ".mcp-breakwater"), join(homedir(), ".mcp-breakwater", "audit.jsonl"), join(dir, "policy.yaml")],
      warnings: [],
    });
  });

  it("keeps every detector when it only adds a pattern", () => {
    const { egress_redaction } = load("egress_redaction:\n  custom_patterns: [{ id: order-id, regex: 'ORD-\\d+' }]\n");
    expect(egress_redaction).toEqual({
      enabled: true,
      detectors: [...DETECTORS],
      custom_patterns: [{ id: "order-id", regex: /ORD-\d+/u, replacement: "[REDACTED:ORDER-ID]" }],
    });
  });

  it("resolves paths against its own folder, not the working directory", () => {
    mkdirSync(join(dir, "src"), { recursive: true });
    const text = `defaults: { audit_log: logs/audit.jsonl }\n${rule("a", '{ path_jail: { arg_field: path, allowed_roots: ["./", src, ../other, "~/notes"] } }')}`;
    const { defaults, rules } = load(text);
    expect(defaults.audit_log).toBe(join(dir, "logs", "audit.jsonl"));
    expect(rules[0]!.constraints!.path_jail).toEqual({
      arg_field: ["path"],
      allowed_roots: [dir, join(dir, "src"), resolve(dir, "../other"), join(homedir(), "notes")],
      deny_globs: [],
    });
  });

  it.runIf(process.platform === "win32").each(["C:", "C:\\", "C:/Users/..", "//?/C:/", "//server/share"])(
    "refuses %s, a whole drive on Windows",
    (root) => {
      const text = rule("a", `{ path_jail: { arg_field: path, allowed_roots: ['${root}'] } }`);
      expect(() => load(text)).toThrow("allowed_roots[0]: a whole drive or file system");
    },
  );

  it("accepts one value where a list is allowed", () => {
    const { sql_readonly_ast } = constraintsOf(rule("a", "{ sql_readonly_ast: { arg_field: sql, dialect: mysql } }"));
    expect(sql_readonly_ast).toEqual({ arg_field: ["sql"], dialect: ["mysql"] });
  });

  it("stores domains the way the URL parser writes them", () => {
    const domains = ["API.GitHub.com", "*.Example.com", "bücher.example", "127.1", "[::1]"];
    const { url_allowlist } = constraintsOf(
      rule("a", `{ url_allowlist: { arg_field: url, allowed_domains: ${JSON.stringify(domains)} } }`),
    );
    expect(url_allowlist!.allowed_domains).toEqual([
      "api.github.com",
      "*.example.com",
      "xn--bcher-kva.example",
      "127.0.0.1",
      "[::1]",
    ]);
  });

  it.each(["https://a.com", "a.com/x", "a.com:443", "user@a.com", "a.com?x", "a.com#x", "*", "*.*.com", "a.*.com", "%61.com", "a b"])(
    "refuses %s as a domain",
    (domain) => {
      const text = rule("a", `{ url_allowlist: { arg_field: url, allowed_domains: [${JSON.stringify(domain)}] } }`);
      expect(() => load(text)).toThrow("not a host name");
    },
  );

  it("reports every problem, in the order of the file", () => {
    const text = "mode: off\ndefaults: { on_error: allow, audit: x }\nrules:\n  - id: a\n    match: { tools: [] }\n";
    const reported = () => load(text);
    expect(reported).toThrow(/:2 {2}mode: .*\n.*\n.*:3 {2}defaults\.on_error: .*\n.*\n.*:3 {2}defaults\.audit: /);
    expect(reported).toThrow(/:5 {2}rules\[0\]\.action: missing\.\n.*\n.*:6 {2}rules\[0\]\.match\.tools: must not be empty/);
  });
});

describe("extends", () => {
  const ids = (text: string) => load(text).rules.map(({ id }) => id);
  const presetIds = loadPreset("dev-safe").rules.map(({ id }) => id);

  it("adds the file's rules to the preset's", () => {
    const text = `extends: dev-safe\n${rule("mine", "{ block_secrets: true }")}`;
    expect(presetIds).toEqual(["dev-safe/sql", "dev-safe/files", "dev-safe/hidden-paths", "dev-safe/file-resources", "dev-safe/destructive"]);
    expect(ids(text)).toEqual([...presetIds, "mine"]);
  });

  it("replaces a preset rule that has the same ID, and only that one", () => {
    const mine = rule("dev-safe/sql", "{ sql_readonly_ast: { arg_field: sql, dialect: postgresql } }", "tools: [query]");
    const { rules } = load(`extends: dev-safe\n${mine}`);
    expect(rules.map(({ id }) => id).sort()).toEqual([...presetIds].sort());
    expect(rules.filter(({ id }) => id === "dev-safe/sql")).toEqual([
      {
        id: "dev-safe/sql",
        match: { tools: ["query"] },
        constraints: { sql_readonly_ast: { arg_field: ["sql"], dialect: ["postgresql"] } },
        action: "allow",
      },
    ]);
  });

  it("lets the file's settings win, one key at a time", () => {
    const { defaults, egress_redaction } = load(
      "extends: strict-readonly\ndefaults: { approval_timeout_seconds: 60 }\negress_redaction: { detectors: [email] }\n",
    );
    expect(defaults).toMatchObject({ action: "deny", approval_timeout_seconds: 60 });
    expect(egress_redaction).toEqual({ enabled: true, detectors: ["email"], custom_patterns: [] });
    expect(load("extends: dev-safe\n").defaults.action).toBe("allow");
    expect(load("extends: dev-safe\ndefaults: { action: deny }\n").defaults.action).toBe("deny");
  });

  it.each(["dev-safe/sq", "strict-readonly/sql", "dev-safe/"])("refuses the ID %s, which replaces nothing", (id) => {
    expect(() => load(`extends: dev-safe\n${rule(id, "{ block_secrets: true }")}`)).toThrow(/rules\[0\]\.id: /);
  });

  it("resolves the preset's folders against the file's folder", () => {
    expect(load("extends: dev-safe\n").rules[1]!.constraints!.path_jail!.allowed_roots).toEqual([dir]);
  });
});

describe("the folder a preset is used in", () => {
  const roots = (name: string, folder: string) => {
    const { rules, warnings } = loadPreset(name, folder);
    return { warnings, roots: rules.flatMap(({ constraints }) => constraints?.path_jail?.allowed_roots ?? []) };
  };

  it("is the only one that file tools may use", () => {
    expect(roots("strict-readonly", dir)).toEqual({ warnings: [], roots: [dir] });
    expect(roots("dev-safe", dir)).toEqual({ warnings: [], roots: [dir, dir] });
  });

  it.each([
    ["a whole drive", parse(dir).root],
    ["the home folder", homedir()],
    ["the folder above it", dirname(homedir())],
  ])("allows no files when it is %s", (_, folder) => {
    for (const name of ["strict-readonly", "dev-safe"]) {
      const { rules, warnings } = loadPreset(name, folder);
      const jails = rules.flatMap(({ constraints }) => constraints?.path_jail ?? []);
      expect(jails.length).toBeGreaterThan(0);
      expect(jails.flatMap((jail) => jail.allowed_roots)).toEqual([]);
      expect(warnings).toEqual([expect.stringContaining(`${name} allows no files, because it would have to allow all of ${folder}`)]);
    }
    expect(loadPreset("pii-only", folder).warnings).toEqual([]);
  });

  it("does not limit what the file's own rules allow", () => {
    const { rules, warnings } = load(`${rule("a", '{ path_jail: { arg_field: path, allowed_roots: ["~"] } }')}`);
    expect(rules[0]!.constraints!.path_jail!.allowed_roots).toEqual([homedir()]);
    expect(warnings).toEqual([]);
  });
});

describe("the presets", () => {
  it.each(PRESET_NAMES)("%s masks with every detector and gives each rule its own ID", (name) => {
    const { mode, egress_redaction, rules } = loadPreset(name);
    expect(mode).toBe("enforce");
    expect(egress_redaction).toMatchObject({ enabled: true, detectors: [...DETECTORS] });
    expect(new Set(rules.map(({ id }) => id)).size).toBe(rules.length);
  });

  it("deny or allow what no rule matches, as SPEC.md says", () => {
    expect(PRESET_NAMES.map((name) => [name, loadPreset(name).defaults.action])).toEqual([
      ["strict-readonly", "deny"],
      ["dev-safe", "allow"],
      ["pii-only", "allow"],
    ]);
  });

  // One dialect is not enough: PostgreSQL's parser takes some SQLite DELETE statements for a SELECT.
  it.each(["strict-readonly", "dev-safe"])("%s checks SQL in every dialect", (name) => {
    const sql = loadPreset(name).rules.find(({ id }) => id === `${name}/sql`);
    expect(sql!.constraints!.sql_readonly_ast!.dialect).toEqual(["postgresql", "mysql", "sqlite"]);
  });
});
