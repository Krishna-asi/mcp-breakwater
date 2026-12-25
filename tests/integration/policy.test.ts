import { execFile } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, parse, resolve } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { CLI, linkFolder, MOCK_SERVER, ProxyProcess, tempDir } from "./harness.js";

/** The examples in SPEC.md, so that the documented format is the one that is tested. */
const [EXAMPLE, EXTENDING] = [...readFileSync("SPEC.md", "utf8").matchAll(/```yaml\n([\s\S]+?)```/g)].map(
  ([, yaml]) => yaml,
) as [string, string];
const DRIVE = parse(resolve()).root;

function policy(text: string | Buffer): string {
  const file = join(tempDir(), "policy.yaml");
  writeFileSync(file, text);
  return file;
}

/** Runs the CLI in front of a server that would leave a file behind if it started. */
function launch(options: string[], cwd = tempDir()) {
  const pidFile = join(tempDir(), "pid");
  const args = [CLI, ...options, "--", process.execPath, MOCK_SERVER, "--pid", pidFile];
  return new Promise<{ code: number; stdout: string; stderr: string; started: boolean }>((done) => {
    const child = execFile(process.execPath, args, { cwd }, (error, stdout, stderr) =>
      done({ code: error ? Number(error.code) : 0, stdout, stderr, started: existsSync(pidFile) }),
    );
    child.stdin!.end();
  });
}

/** Runs one CLI process per case, eight at a time, because starting them one by one is slow. */
function launchAll(cases: Record<string, () => string[]>) {
  const results: Record<string, Awaited<ReturnType<typeof launch>>> = {};
  beforeAll(async () => {
    const waiting = Object.entries(cases);
    const worker = async () => {
      for (let next; (next = waiting.pop()); ) results[next[0]] = await launch(next[1]());
    };
    await Promise.all(Array.from({ length: 8 }, worker));
  }, 60_000);
  return results;
}

describe("a policy that loads", () => {
  const extending = (preset: string) => `version: "1"\nextends: ${preset}\n`;
  const cases = {
    "the example in SPEC.md": () => ["--policy", policy(EXAMPLE), "--mode", "observe"],
    "the example that replaces a preset's rule": () => ["--policy", policy(EXTENDING), "--mode", "observe"],
    "the example with Windows line endings": () => ["--policy", policy(EXAMPLE.replaceAll("\n", "\r\n")), "--mode", "observe"],
    "strict-readonly": () => ["--preset", "strict-readonly", "--mode", "observe"],
    "dev-safe": () => ["--preset", "dev-safe", "--mode=observe"],
    "pii-only": () => ["--preset", "pii-only", "--mode", "observe"],
    "a file that extends strict-readonly": () => ["--policy", policy(extending("strict-readonly")), "--mode", "observe"],
    "a file that extends dev-safe": () => ["--policy", policy(extending("dev-safe")), "--mode", "observe"],
    "a file that sets observe mode itself": () => ["--policy", policy('version: "1"\nmode: observe')],
  };
  const results = launchAll(cases);

  it.each(Object.keys(cases))("%s", (name) => {
    expect(results[name]).toMatchObject({ code: 0, started: true });
    expect(results[name]!.stderr).toContain("Warning: observe mode protects nothing");
    expect(results[name]!.stderr).toContain("Warning: this version does not write the audit log yet");
    expect(results[name]!.stderr).not.toContain("allows no files");
  });

  it.each([
    ["the top of a drive", DRIVE],
    ["the home folder", homedir()],
  ])("a preset started in %s, but it allows no files there", async (_, folder) => {
    const { code, stderr, started } = await launch(["--preset", "dev-safe", "--mode", "observe"], folder);
    expect({ code, started }).toEqual({ code: 0, started: true });
    expect(stderr).toContain(`Warning: dev-safe allows no files, because it would have to allow all of ${folder}.`);
    expect(stderr).toContain("Fix: to allow a folder, use --policy with a file in it that has extends: dev-safe.");
  });
});

const URL_ALLOWLIST = /      url_allowlist:\n(?: {8}.+\n)+/.exec(EXAMPLE)![0];

/** Edits to the example. `#!` marks the line that the error must name. */
const BAD_EDITS: Record<string, [find: string, replace: string, error: string]> = {
  // Unknown keys, at every level.
  "an unknown key at the top": ["defaults:", "default: {} #!\ndefaults:", "default: unknown key"],
  "an unknown key in defaults": ["  action: deny ", "  audit: off #!\n  action: deny ", "defaults.audit: unknown key"],
  "an unknown key in egress_redaction": ["  enabled: true", "  enabled: true\n  mask: true #!", "egress_redaction.mask: unknown key"],
  "an unknown key in a custom pattern": [
    "    - id: internal_customer_id",
    "    - id: internal_customer_id\n      flags: i #!",
    "egress_redaction.custom_patterns[0].flags: unknown key",
  ],
  "an unknown key in a rule": ["  - id: db-readonly-ast", "  - id: db-readonly-ast\n    priority: 1 #!", "rules[0].priority: unknown key"],
  "an unknown key in match": [
    '      resources: ["file://**"]',
    '      prompts: ["*"] #!\n      resources: ["file://**"]',
    "rules[2].match.prompts: unknown key",
  ],
  "an unknown key in constraints": ["      url_allowlist:", "      sql: {} #!\n      url_allowlist:", "rules[4].constraints.sql: unknown key"],
  "an unknown key in sql_readonly_ast": [
    "        dialect: postgresql",
    "        dialect: postgresql\n        allow_comments: true #!",
    "rules[0].constraints.sql_readonly_ast.allow_comments: unknown key",
  ],
  "an unknown key in path_jail": [
    '        arg_field: ["path", "paths"]',
    '        arg_field: ["path", "paths"]\n        follow_symlinks: true #!',
    "rules[1].constraints.path_jail.follow_symlinks: unknown key",
  ],
  "an unknown key in url_allowlist": [
    '        arg_field: "url"',
    '        arg_field: "url"\n        schemes: [ftp] #!',
    "rules[4].constraints.url_allowlist.schemes: unknown key",
  ],

  // YAML that could mean something else than it seems to.
  "a duplicate key": ["  on_error: deny", "  on_error: deny\n  action: allow #!", "this key is already used above"],
  "a duplicate key in quotes": ["  on_error: deny", '  on_error: deny\n  "action": allow #!', "this key is already used above"],
  "an argument given as a number and as text": [
    '      tools: ["fetch", "http_request"]',
    '      tools: ["fetch"]\n      args: { 1: "^a", "1": "^b" } #!',
    "this key is already used above",
  ],
  "a merge key": ["  on_error: deny", "  <<: { action: allow } #!", "defaults.<<: unknown key"],
  "a __proto__ key": ["  on_error: deny", "  __proto__: { action: allow } #!", "__proto__ cannot be used as a key"],
  "a custom tag": ["  on_error: deny", "  on_error: !env ON_ERROR #!", "YAML tags are not supported"],
  "a tag from YAML 1.1": ["  detectors:\n", "  detectors: !!set #!\n", "YAML tags are not supported"],
  "a second document": ["rules:\n", '--- #!\nversion: "1"\nrules:\n', "a second YAML document starts here"],
  "a syntax error": ["  on_error: deny", "\ton_error: deny #!", "Tabs are not allowed as indentation"],
  "a Windows path in double quotes": [
    '  audit_log: "~/.mcp-breakwater/audit.jsonl"',
    '  audit_log: "C:\\Users\\me\\audit.jsonl" #!',
    "Invalid escape sequence",
  ],

  // Wrong types and values.
  "a version without quotes": ['version: "1"', "version: 1 #!", 'version: must be "1"'],
  "a YAML 1.1 boolean": ["  enabled: true", "  enabled: yes #!", 'egress_redaction.enabled: must be true or false, not "yes"'],
  "text instead of a list": ['      tools: ["fetch", "http_request"]', "      tools: fetch #!", 'rules[4].match.tools: must be a list, not "fetch"'],
  "a list instead of text": ["  - id: fetch-allowlist", "  - id: [fetch] #!", "rules[4].id: must be text, not a list"],
  "an empty list": ['      tools: ["fetch", "http_request"]', "      tools: [] #!", "rules[4].match.tools: must not be empty"],
  "a key with no value": ['  audit_log: "~/.mcp-breakwater/audit.jsonl"', "  audit_log: #!", "defaults.audit_log: has no value"],
  "a timeout in quotes": [
    "  approval_timeout_seconds: 30",
    '  approval_timeout_seconds: "30" #!',
    "defaults.approval_timeout_seconds: must be a whole number from 1 to 3600",
  ],
  "a timeout of zero": [
    "  approval_timeout_seconds: 30",
    "  approval_timeout_seconds: 0 #!",
    "defaults.approval_timeout_seconds: must be a whole number from 1 to 3600",
  ],
  "a message limit over 256 MB": [
    "  on_error: deny",
    "  max_message_bytes: 268435457 #!",
    "defaults.max_message_bytes: must be a whole number from 1024 to 268435456",
  ],
  "a timeout that never ends": [
    "  approval_timeout_seconds: 30",
    "  approval_timeout_seconds: .inf #!",
    "defaults.approval_timeout_seconds: must be a whole number from 1 to 3600",
  ],
  "an unknown action": ["    action: require_approval", "    action: ask #!", 'rules[3].action: "ask" is not supported'],
  "an unknown mode": ["defaults:", "mode: audit #!\ndefaults:", 'mode: "audit" is not supported'],
  "an unknown preset": ["defaults:", "extends: safe #!\ndefaults:", 'extends: "safe" is not supported'],
  "an unknown detector": ["    - ssn", "    - passport #!", 'egress_redaction.detectors[2]: "passport" is not supported'],

  // Values that would turn off a fixed protection.
  "on_error: allow": ["  on_error: deny", "  on_error: allow #!", "defaults.on_error: this protection cannot be turned off"],
  "block_multi_statement: false": [
    "        block_multi_statement: true",
    "        block_multi_statement: false #!",
    "rules[0].constraints.sql_readonly_ast.block_multi_statement: this protection cannot be turned off",
  ],
  "block_write_ctes: false": [
    "        block_write_ctes: true",
    "        block_write_ctes: false #!",
    "rules[0].constraints.sql_readonly_ast.block_write_ctes: this protection cannot be turned off",
  ],
  "allow_statements with insert": [
    '        allow_statements: ["select"]',
    '        allow_statements: ["select", "insert"] #!',
    "rules[0].constraints.sql_readonly_ast.allow_statements: this protection cannot be turned off",
  ],

  // Constraints that would not protect anything.
  "a missing dialect": [
    '      sql_readonly_ast:\n        arg_field: ["sql", "query"]\n        dialect: postgresql\n',
    '      sql_readonly_ast: #!\n        arg_field: ["sql", "query"]\n',
    "rules[0].constraints.sql_readonly_ast.dialect: missing",
  ],
  "an unknown dialect in a list": [
    "        dialect: postgresql",
    "        dialect: [mysql, oracle] #!",
    'rules[0].constraints.sql_readonly_ast.dialect[1]: "oracle" is not supported',
  ],
  "a whole drive as a root": [
    '        arg_field: ["path", "paths"]\n        allowed_roots: ["./"]',
    '        arg_field: ["path", "paths"]\n        allowed_roots: ["./", "/"] #!',
    "rules[1].constraints.path_jail.allowed_roots[1]: a whole drive or file system",
  ],
  "a relative path to the whole drive": [
    '        arg_field: ["path", "paths"]\n        allowed_roots: ["./"]',
    `        arg_field: ["path", "paths"]\n        allowed_roots: ["${"../".repeat(40)}"] #!`,
    "rules[1].constraints.path_jail.allowed_roots[0]: a whole drive or file system",
  ],
  "a path jail that names no argument": [
    '      path_jail:\n        arg_field: ["path", "paths"]',
    "      path_jail: #!",
    "rules[1].constraints.path_jail.arg_field: missing",
  ],
  "a URL as an allowed domain": [
    '"registry.npmjs.org"]',
    '"https://registry.npmjs.org"] #!',
    "rules[4].constraints.url_allowlist.allowed_domains[2]: not a host name",
  ],
  "every domain": ['"registry.npmjs.org"]', '"*"] #!', "rules[4].constraints.url_allowlist.allowed_domains[2]: not a host name"],
  "constraints on a deny rule": [
    `    constraints:\n${URL_ALLOWLIST}    action: allow`,
    `    constraints: #!\n${URL_ALLOWLIST}    action: deny`,
    "rules[4].constraints: a deny rule blocks every matching call",
  ],

  // Patterns that would load but never match.
  "a regex that does not compile": [
    '      regex: "\\\\bCUST-[0-9]{8}\\\\b"',
    '      regex: "CUST-[0-9" #!',
    "egress_redaction.custom_patterns[0].regex: not a valid regular expression (Unterminated character class)",
  ],
  "a regex with an escape that JavaScript does not know": [
    '      regex: "\\\\bCUST-[0-9]{8}\\\\b"',
    "      regex: '\\h+' #!",
    "egress_redaction.custom_patterns[0].regex: not a valid regular expression (Invalid escape)",
  ],
  "a regex over 1,000 characters": [
    '      regex: "\\\\bCUST-[0-9]{8}\\\\b"',
    `      regex: ${"a".repeat(1_001)} #!`,
    "egress_redaction.custom_patterns[0].regex: longer than 1000 characters",
  ],
  "a backslash that YAML reads as a backspace": [
    '      regex: "\\\\bCUST-[0-9]{8}\\\\b"',
    '      regex: "\\bCUST-[0-9]{8}\\b" #!',
    "egress_redaction.custom_patterns[0].regex: contains an invisible character",
  ],
  "a regex that matches empty text": [
    '      regex: "\\\\bCUST-[0-9]{8}\\\\b"',
    '      regex: "[0-9]*" #!',
    "egress_redaction.custom_patterns[0].regex: matches empty text",
  ],
  "a replacement that is not a label": [
    '      replacement: "[REDACTED:INTERNAL_CUST_ID]"',
    '      replacement: "$&" #!',
    "egress_redaction.custom_patterns[0].replacement: must have the form [REDACTED:NAME]",
  ],
  "a deny glob with a backslash": [
    '        allowed_roots: ["./"]\n        deny_globs: ["**/.env*", "**/*.pem", "**/*.key", "**/.ssh/**", "**/.aws/**"]\n    action: allow\n\n  - id: fs-deny-secrets-resources',
    "        allowed_roots: [\"./\"]\n        deny_globs: ['**\\.env*'] #!\n    action: allow\n\n  - id: fs-deny-secrets-resources",
    "rules[1].constraints.path_jail.deny_globs[0]: contains a backslash",
  ],
  "a deny glob with braces": [
    '      tools: ["read_file", "read_text_file", "read_multiple_files", "write_file", "list_directory"]\n    constraints:\n      path_jail:\n        arg_field: ["path", "paths"]\n        allowed_roots: ["./"]\n        deny_globs: ["**/.env*", "**/*.pem"',
    '      tools: ["read_file"]\n    constraints:\n      path_jail:\n        arg_field: ["path", "paths"]\n        allowed_roots: ["./"]\n        deny_globs: ["**/.env*", "**/*.{pem,crt}" #!\n          ',
    "rules[1].constraints.path_jail.deny_globs[1]: only * and ** are special here",
  ],
  "a pattern that ends with a space": [
    '      resources: ["file://**"]',
    '      resources: ["file://** "] #!',
    "rules[2].match.resources[0]: starts or ends with a space",
  ],
  "several tool names in one text": ['["fetch", "http_request"]', '["fetch, http_request"] #!', "rules[4].match.tools[0]: not a tool name or pattern"],
  "an invisible character in an argument name": [
    '      tools: ["fetch", "http_request"]',
    '      tools: ["fetch"]\n      args: { "url\\t": "^http" } #!',
    "rules[4].match.args.url\t: starts or ends with a space",
  ],
  "a regex as a tool name": [
    '"delete_*", "slack_post_message"]',
    '"^delete_", "slack_post_message"] #!',
    "rules[3].match.tools[2]: not a tool name or pattern",
  ],

  // Rules that contradict themselves.
  "empty constraints": [`    constraints:\n${URL_ALLOWLIST}`, "    constraints: {} #!\n", "rules[4].constraints: must not be empty"],
  "empty args": [
    '      tools: ["fetch", "http_request"]',
    '      tools: ["fetch"]\n      args: {} #!',
    "rules[4].match.args: must not be empty",
  ],
  "a tool constraint on a resource rule": [
    "      path_jail:\n        allowed_roots",
    "      block_secrets: true #!\n      path_jail:\n        allowed_roots",
    "rules[2].constraints.block_secrets: works only with match.tools",
  ],
  "a rule for tools and resources": [
    '    match:\n      resources: ["file://**"]',
    '    match: #!\n      tools: ["read"]\n      resources: ["file://**"]',
    "rules[2].match: has both tools and resources",
  ],
  "a rule for nothing": [
    '    match:\n      tools: ["fetch", "http_request"]',
    "    match: {} #!",
    "rules[4].match: has no tools or resources",
  ],
  "arguments on a resource rule": [
    '      resources: ["file://**"]',
    '      args: { path: "x" } #!\n      resources: ["file://**"]',
    "rules[2].match.args: resources have no arguments",
  ],
  "arg_field on a resource rule": [
    "      path_jail:\n        allowed_roots",
    "      path_jail:\n        arg_field: uri #!\n        allowed_roots",
    "rules[2].constraints.path_jail.arg_field: resources have no arguments",
  ],
  "a pattern ID used twice": [
    '      replacement: "[REDACTED:INTERNAL_CUST_ID]"',
    "    - id: internal_customer_id #!\n      regex: x",
    "egress_redaction.custom_patterns[1].id: this ID is already used",
  ],
  "an ID used twice": ["  - id: fetch-allowlist", "  - id: db-readonly-ast #!", "rules[4].id: this ID is already used"],
  "a reserved ID": ["  - id: fetch-allowlist", "  - id: default #!", 'rules[4].id: "default" is reserved'],
  "an ID that replaces nothing": ["  - id: fetch-allowlist", "  - id: dev-safe/sql #!", "rules[4].id: no preset rule with this ID to replace"],
};

describe("a policy that is refused", () => {
  const edit = ([find, replace]: [string, string, string]) => {
    if (EXAMPLE.split(find).length !== 2) throw new Error(`not found exactly once in the example: ${find}`);
    return EXAMPLE.replace(find, () => replace);
  };
  const results = launchAll(
    Object.fromEntries(Object.entries(BAD_EDITS).map(([name, change]) => [name, () => ["--policy", policy(edit(change))]])),
  );

  it.each(Object.keys(BAD_EDITS))("%s", (name) => {
    const text = edit(BAD_EDITS[name]!);
    const line = text.slice(0, text.indexOf("#!")).split("\n").length;
    const { code, stdout, stderr, started } = results[name]!;
    expect({ code, stdout, started }).toEqual({ code: 2, stdout: "", started: false });
    expect(stderr).toContain(`policy.yaml:${line}  ${BAD_EDITS[name]![2]}`);
    expect(stderr).toMatch(/^\[mcp-breakwater\] Fix: ./m);
  });
});

describe("a policy that is refused as a whole", () => {
  const bomb = ["a: &a [x, x, x, x, x, x, x, x, x]"];
  for (const [from, to] of ["ab", "bc", "cd", "de"]) bomb.push(`${to}: &${to} [${Array(9).fill(`*${from}`).join(", ")}]`);
  const linkToDrive = () => {
    const dir = tempDir();
    linkFolder(DRIVE, join(dir, "link"));
    writeFileSync(join(dir, "policy.yaml"), EXAMPLE.replace('allowed_roots: ["./"]', 'allowed_roots: ["link"]'));
    return join(dir, "policy.yaml");
  };
  const cases: Record<string, [options: () => string[], error: string]> = {
    "an alias bomb": [() => ["--policy", policy(bomb.join("\n"))], "Excessive alias count"],
    "an alias to nothing": [() => ["--policy", policy('version: "1"\nrules: *missing')], "Unresolved alias"],
    "an empty file": [() => ["--policy", policy("# nothing yet\n")], "the file is empty"],
    "a list": [() => ["--policy", policy('- version: "1"')], "policy.yaml:1  must be a group of keys, not a list"],
    "a merge key in YAML 1.1": [
      () => ["--policy", policy('%YAML 1.1\n---\nversion: "1"\ndefaults:\n  <<: { action: allow }\n')],
      "policy.yaml:5  defaults.<<: unknown key",
    ],
    "masking with nothing to look for": [
      () => ["--policy", policy('version: "1"\negress_redaction: { detectors: [] }')],
      "policy.yaml:2  egress_redaction.detectors: nothing to look for",
    ],
    "a missing version": [() => ["--policy", policy("mode: observe")], 'policy.yaml:1  version: must be "1"'],
    "UTF-16, as Windows PowerShell writes it": [
      () => ["--policy", policy(Buffer.from('\uFEFFversion: "1"', "utf16le"))],
      "not valid UTF-8",
    ],
    "a link to the whole drive": [() => ["--policy", linkToDrive()], "allowed_roots[0]: a whole drive or file system"],
    "a missing file": [() => ["--policy", join(tempDir(), "none.yaml")], "(ENOENT)"],
    "a folder": [() => ["--policy", tempDir()], "(EISDIR)"],
    "an unknown preset": [() => ["--preset", "safe"], 'Unknown preset "safe"'],
    "no policy": [() => [], "No policy given"],
    "a policy and a preset": [() => ["--policy", policy(EXAMPLE), "--preset", "dev-safe"], "cannot be combined"],
    "an unknown mode": [() => ["--preset", "pii-only", "--mode", "off"], 'Unknown mode "off"'],
    "a repeated option": [() => ["--preset", "pii-only", "--mode", "enforce", "--mode", "observe"], "--mode is given more than once"],
    "an option without a value": [() => ["--policy"], "argument missing"],
    "an unknown option": [() => ["--preset", "pii-only", "--polcy", "x"], "Unknown option '--polcy'"],
    "an argument without --": [() => ["--preset", "pii-only", "node"], "Unexpected argument 'node'"],

    // Enforce mode must not start while it cannot do what the policy asks.
    "enforcing the example": [() => ["--policy", policy(EXAMPLE)], "cannot ask for approval yet, as in saas-write-approval."],
    "enforcing dev-safe": [
      () => ["--preset", "dev-safe", "--mode", "enforce"],
      "cannot ask for approval yet, as in dev-safe/destructive.",
    ],
    "enforcing an approval by default": [
      () => ["--policy", policy(unmasked("require_approval"))],
      "cannot ask for approval yet, as in defaults.action.",
    ],
    "enforcing a file set to observe": [
      () => ["--policy", policy(`mode: observe\n${unmasked("require_approval")}`), "--mode", "enforce"],
      "cannot ask for approval yet, as in defaults.action.",
    ],
  };
  const results = launchAll(Object.fromEntries(Object.entries(cases).map(([name, [options]]) => [name, options])));

  it.each(Object.keys(cases))("%s", (name) => {
    const { code, stdout, stderr, started } = results[name]!;
    expect({ code, stdout, started }).toEqual({ code: 2, stdout: "", started: false });
    expect(stderr).toContain(cases[name]![1]);
    expect(stderr).toMatch(/^\[mcp-breakwater\] Fix: ./m);
  });
});

/** A policy without masking or rules. */
function unmasked(action: string, extra = ""): string {
  return `version: "1"\ndefaults:\n  action: ${action}\n${extra}egress_redaction:\n  enabled: false\n`;
}

/** Starts a server that records what it receives, behind a policy. */
function guarded(text: string, ...options: string[]) {
  const record = join(tempDir(), "received");
  const proxy = new ProxyProcess([process.execPath, MOCK_SERVER, "--record", record], ["--policy", policy(text), ...options]);
  return { proxy, received: () => readFileSync(record, "utf8").split("\n").slice(0, -1) };
}

const call = (id: number | string, name = "read") =>
  `{"jsonrpc":"2.0","id":${JSON.stringify(id)},"method":"tools/call","params":{"name":"${name}","arguments":{"key":"secret-value"}}}`;
const read = (id: number) => `{"jsonrpc":"2.0","id":${id},"method":"resources/read","params":{"uri":"file:///secret-value"}}`;
const echo = (id: number) => `{"jsonrpc":"2.0","id":${id},"method":"echo"}`;

it("enforces pii-only, which masks and has no rules", async () => {
  const { code, stderr, started } = await launch(["--preset", "pii-only"]);
  expect({ code, started }).toEqual({ code: 0, started: true });
  expect(stderr).toBe("[mcp-breakwater] Warning: this version does not write the audit log yet.\n");
});

describe("defaults.action", () => {
  it("denies tool calls and resource reads, and forwards the rest", async () => {
    const { proxy, received } = guarded(unmasked("deny"));
    proxy.write(`${[call(1), read(2), call("three"), echo(4)].join("\n")}\n`);
    await proxy.reply(4);

    const denied = (id: number | string, target: string) => ({
      jsonrpc: "2.0",
      id,
      error: {
        code: -31001,
        message: `Blocked by mcp-breakwater: no rule allows this ${target}.`,
        data: { rule_id: "default", reason: "no_matching_rule" },
      },
    });
    expect(proxy.messages().slice(0, 3)).toEqual([denied(1, "tool"), denied(2, "resource"), denied("three", "tool")]);
    expect(received()).toEqual([echo(4)]);
    expect(proxy.stdout + proxy.stderr).not.toContain("secret-value");
  });

  it("denies a call however its method is written, and one that expects no reply", async () => {
    const { proxy, received } = guarded(unmasked("deny"));
    const disguised = [
      call(1).replace("tools/call", String.raw`tools\/call`),
      call(2).replace("tools/call", String.raw`\u0074ools/c\u0061ll`),
      `  ${call(3)}\r`,
      `[${call(4)}]`,
      call(5).replace('"method"', '"method":"echo","method"'),
      call(6).replace('"method"', '"Method":"echo","method"'),
      read(7).replace('"id":7,', ""),
    ];
    proxy.write(`${disguised.join("\n")}\n${echo(8)}\n`);
    await proxy.reply(8);
    expect(received()).toEqual([echo(8)]);
    expect(proxy.messages().map(({ id, error }) => [id, error?.code])).toEqual([
      [1, -31001],
      [2, -31001],
      [3, -31001],
      [null, -32600],
      [5, -32600],
      [6, -32600],
      [8, undefined],
    ]);
  });

  it("forwards calls byte for byte when it is allow", async () => {
    const { proxy, received } = guarded(unmasked("allow"));
    const spaced = String.raw`{ "jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"n":12345678901234567890,"s":"\u00e9"} }`;
    proxy.write(`${spaced}\n${read(2)}\n${echo(3)}\n`);
    await proxy.reply(3);
    expect(received()).toEqual([spaced, read(2), echo(3)]);
    expect(proxy.stderr).toContain("Warning: egress_redaction is off");
    expect(proxy.stderr).toContain("Warning: this version does not write the audit log yet");
  });

  it("denies nothing in observe mode, even if the file says enforce", async () => {
    const { proxy, received } = guarded(`mode: enforce\n${unmasked("deny")}`, "--mode", "observe");
    proxy.write(`${call(1)}\n${read(2)}\n${echo(3)}\n`);
    await proxy.reply(3);
    expect(received()).toEqual([call(1), read(2), echo(3)]);
    expect(proxy.messages()).toHaveLength(1);
    expect(proxy.stderr).toContain("Warning: observe mode protects nothing");
  });

  it("is enforced when --mode overrides a file that says observe", async () => {
    const { proxy, received } = guarded(`mode: observe\n${unmasked("deny")}`, "--mode", "enforce");
    proxy.write(`${call(1)}\n${echo(2)}\n`);
    await proxy.reply(2);
    expect(received()).toEqual([echo(2)]);
    expect(proxy.stderr).not.toContain("observe");
  });
});

describe("defaults.max_message_bytes", () => {
  // The server answers this method briefly, so that only the request is large.
  const padded = (id: number, size: number) => {
    const line = `{"jsonrpc":"2.0","id":${id},"method":"argv","params":""}`;
    return line.replace('""', `"${"x".repeat(size - line.length)}"`);
  };

  it("lowers the limit", async () => {
    const { proxy, received } = guarded(unmasked("allow", "  max_message_bytes: 2000\n"));
    proxy.write(`${padded(1, 2_000)}\n`);
    expect(await proxy.reply(1)).toMatchObject({ id: 1 });
    proxy.write(`${padded(2, 2_001)}\n`);
    expect(await proxy.exit).toBe(1);
    expect(proxy.stderr).toContain("client message is larger than 2000 bytes");
    expect(received()).toHaveLength(1);
  });

  it("raises the limit", async () => {
    const { proxy } = guarded(unmasked("allow", "  max_message_bytes: 12000000\n"));
    proxy.write(`${padded(1, 11_000_000)}\n`);
    expect(await proxy.reply(1)).toMatchObject({ id: 1 });
  });
});
