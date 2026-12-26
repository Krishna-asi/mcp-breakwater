// init, wrap and doctor: the built CLI edits real config files and starts real servers from them.
import { spawn, type SpawnOptions } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { CLI, isWindows, tempDir, until } from "./harness.js";

const SDK_SERVER = resolve("tests/fixtures/sdk-server.mjs");
const node = process.execPath;

/** A project and a home folder of its own, with these config files. */
function project(files: Record<string, unknown> = {}) {
  // On macOS, the temp folder is behind a link, and a process started in it sees the real path.
  const root = realpathSync(tempDir());
  const [cwd, home] = [join(root, "project"), join(root, "home")];
  mkdirSync(cwd);
  mkdirSync(home);
  const env = {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    APPDATA: join(home, "AppData", "Roaming"),
    LOCALAPPDATA: join(home, "AppData", "Local"),
    XDG_CONFIG_HOME: join(home, ".config"),
  };
  const write = (path: string, content: unknown) => {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), typeof content === "string" ? content : `${JSON.stringify(content, null, 2)}\n`);
  };
  for (const [path, content] of Object.entries(files)) write(path, content);
  const run = async (args: string[], options: SpawnOptions = {}, cli = CLI) => {
    const child = spawn(node, [cli, ...args], { cwd, env, stdio: ["ignore", "pipe", "pipe"], ...options });
    let [stdout, stderr] = ["", ""];
    child.stdout!.on("data", (chunk) => (stdout += chunk));
    child.stderr!.on("data", (chunk) => (stderr += chunk));
    const code = await new Promise((done) => child.on("close", done));
    return { code, stdout, stderr };
  };
  const read = (path: string) => readFileSync(join(root, path), "utf8");
  return { root, cwd, home, env, run, write, read, servers: (path: string) => JSON.parse(read(path)).mcpServers };
}

const CODE = "project/.mcp.json";
const DESKTOP = isWindows
  ? "home/AppData/Roaming/Claude/claude_desktop_config.json"
  : process.platform === "darwin"
    ? "home/Library/Application Support/Claude/claude_desktop_config.json"
    : "home/.config/Claude/claude_desktop_config.json";
const sdk = { command: node, args: [SDK_SERVER] };
const both = { mcpServers: { local: sdk, remote: { type: "http", url: "https://example.com/mcp" } } };
const POLICY = 'version: "1"\nextends: dev-safe\n';

describe("init", () => {
  it("creates a policy, wraps the servers and checks that it works", async () => {
    const { run, read, servers, cwd } = project({ [CODE]: both });
    const before = read(CODE);
    const { code, stdout, stderr } = await run(["init", "--yes"]);
    expect({ code, stdout }).toEqual({ code: 0, stdout: "" });
    expect(stderr).toContain("Found 2 MCP servers in Claude Code (.mcp.json)");
    expect(stderr).toMatch(/remote +- +skipped: only stdio servers are supported/);
    expect(stderr).toMatch(/ok +policy .*policy\.yaml\s+valid, test secrets masked, blocked call stopped/);
    expect(stderr).toMatch(/ok +local, Claude Code \(\.mcp\.json\)\s+protected, started, 2 tools/);
    expect(stderr).toContain("Restart Claude Code to use the change.");

    expect(read("project/policy.yaml")).toContain("extends: dev-safe\n");
    expect(servers(CODE)).toEqual({
      local: { command: node, args: [CLI, "--policy", join(cwd, "policy.yaml"), "--", node, SDK_SERVER] },
      remote: both.mcpServers.remote,
    });
    expect(read(`${CODE}.breakwater-backup`)).toBe(before);

    // A second run finds nothing to do, and keeps the policy.
    const wrapped = read(CODE);
    const again = await run(["init", "--yes"]);
    expect(again.code).toBe(0);
    expect(again.stderr).toMatch(/local .*already wrapped/);
    expect(again.stderr).toContain("it already exists");
    expect(read(CODE)).toBe(wrapped);
    expect(existsSync(`${cwd}/.mcp.json.2.breakwater-backup`)).toBe(false);
  });

  it("changes nothing without an answer", async () => {
    const { run, read, cwd } = project({ [CODE]: both });
    const before = read(CODE);
    const { code, stderr } = await run(["init"]);
    expect(code).toBe(2);
    expect(stderr).toContain("Fix: run it in a terminal, or add --yes.");
    expect(read(CODE)).toBe(before);
    expect(readdirSync(cwd)).toEqual([".mcp.json"]);
  });

  it("finds Claude Desktop and Cursor, and allows the folders of their file servers", async () => {
    const data = tempDir();
    const files = { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", data] };
    const { run, servers, read } = project({
      [DESKTOP]: { mcpServers: { files } },
      "home/.cursor/mcp.json": { mcpServers: { local: sdk } },
      "project/.cursor/mcp.json": { mcpServers: { local: sdk } },
    });
    // The file server is not started, because that would download it.
    const { stderr } = await run(["wrap", "--preset", "dev-safe", "--yes"]);
    expect(stderr).toContain("in Claude Desktop (");
    expect(stderr).toContain("Wrapped 1 server in Cursor (.cursor");
    for (const path of ["home/.cursor/mcp.json", "project/.cursor/mcp.json"]) expect(servers(path).local.args).toContain("--preset");
    expect(servers(DESKTOP).files.args.slice(-4)).toEqual(["npx", ...files.args]);

    const init = await run(["init", "--yes", "--client", "cursor"]);
    expect(init.stderr).not.toContain("Claude Desktop");
    expect(read("project/policy.yaml")).not.toContain("allowed_roots");
  });

  it("does not overwrite a policy, or go on with a broken one", async () => {
    const { run, read } = project({ [CODE]: both, "project/policy.yaml": "version: 2\n" });
    const before = read(CODE);
    expect(await run(["init", "--yes"])).toMatchObject({ code: 2, stderr: expect.stringContaining("policy.yaml:1") });
    expect(read(CODE)).toBe(before);
    expect(read("project/policy.yaml")).toBe("version: 2\n");
  });

  it("explains where it looked if there are no servers", async () => {
    const { run, cwd } = project({ "home/.claude.json": { mcpServers: { a: sdk } } });
    const { code, stderr } = await run(["init", "--yes"]);
    expect(code).toBe(2);
    expect(stderr).toContain(join(cwd, ".mcp.json"));
    expect(stderr).toContain("claude_desktop_config.json");
    expect(stderr).toContain("~/.claude.json has servers");
    expect(readdirSync(cwd)).toEqual([]);
  });

  it("fails if a server does not work behind the proxy", async () => {
    const { run } = project({ [CODE]: { mcpServers: { bad: { command: "no-such-command-here" }, quits: { command: node, args: ["-e", "console.error('no database')"] } } } });
    const { code, stderr } = await run(["init", "--yes"]);
    expect(code).toBe(1);
    expect(stderr).toMatch(/fail +bad, .*\s+it stopped before it answered/);
    expect(stderr).toMatch(/fail +quits, .*\s+.*Its last message: no database/);
  });
});

describe("wrap", () => {
  it("wraps only the named servers, and undo puts every byte back", async () => {
    const text = `{\n\t"mcpServers": {\n\t\t"a": { "args": ["1"], "command": "x", "env": {"K": "v"} },\n\t\t"b": {"command": "y", "args": []}\n\t}, "n": 1.0\n}`;
    const { run, read, servers, write } = project({ [CODE]: text, "project/policy.yaml": POLICY });
    expect((await run(["wrap", "a", "--yes"])).code).toBe(0);
    expect(servers(CODE).a).toMatchObject({ command: node, env: { K: "v" } });
    expect(servers(CODE).b).toEqual({ command: "y", args: [] });
    expect((await run(["wrap", "--yes"])).code).toBe(0);
    expect(servers(CODE).a.args.filter((arg: string) => arg === "--")).toHaveLength(1);
    expect(servers(CODE).b.command).toBe(node);
    expect(read(`${CODE}.breakwater-backup`)).toBe(text);
    expect(read(`${CODE}.2.breakwater-backup`)).toContain('"command": "y"');

    // Edits that were made in the meantime stay.
    write(CODE, read(CODE).replace('"n": 1.0', '"n": 2.0'));
    expect((await run(["wrap", "--undo", "--yes"])).code).toBe(0);
    expect(read(CODE)).toBe(text.replace("1.0", "2.0"));
  });

  it.runIf(isWindows)("finds Claude Desktop when Windows keeps its settings apart", async () => {
    const path = "home/AppData/Local/Packages/Claude_abc123/LocalCache/Roaming/Claude/claude_desktop_config.json";
    const { run, servers } = project({ [path]: both });
    expect((await run(["wrap", "--preset", "dev-safe", "--yes"])).code).toBe(0);
    expect(servers(path).local.args).toContain("dev-safe");
  });

  it("shows a dry run without changing anything", async () => {
    const { run, read, cwd } = project({ [CODE]: { mcpServers: { db: { command: "npx", args: ["postgres://u:hunter2@h/d"] } } } });
    const before = read(CODE);
    const { code, stderr } = await run(["wrap", "--dry-run", "--preset", "pii-only"]);
    expect(code).toBe(0);
    expect(stderr).toMatch(/db +npx +will wrap/);
    expect(stderr).toContain("Nothing was changed");
    expect(stderr).not.toContain("hunter2");
    expect(read(CODE)).toBe(before);
    expect(readdirSync(cwd)).toEqual([".mcp.json"]);
  });

  it.each([
    [["wrap", "--yes"], "There is no policy.yaml here"],
    [["wrap", "nope", "--preset", "dev-safe", "--yes"], 'There is no server "nope"'],
    [["wrap", "--preset", "dev-safe", "--policy", "x"], "cannot be combined"],
    [["wrap", "--preset", "nope"], "Unknown preset"],
    [["wrap", "--undo", "--preset", "dev-safe"], "--undo needs no policy"],
    [["wrap", "--client", "nope", "--preset", "dev-safe"], 'Unknown client "nope"'],
    [["wrap", "--client", "cursor", "--config", "x", "--preset", "dev-safe"], "cannot be combined"],
    [["wrap", "--config", "x", "--preset", "dev-safe"], "There is no config file"],
    [["init", "extra"], "Fix: "],
    [["doctor", "--nope"], "Fix: "],
  ])("explains %j", async (args, message) => {
    const { run, read } = project({ [CODE]: both });
    const before = read(CODE);
    const { code, stdout, stderr } = await run(args);
    expect({ code, stdout }).toEqual({ code: 2, stdout: "" });
    expect(stderr).toContain(message);
    expect(stderr).toContain("Fix: ");
    expect(read(CODE)).toBe(before);
  });

  it("changes no file if one of them is broken", async () => {
    const { run, read } = project({ [CODE]: both, "home/.cursor/mcp.json": "{ // comment\n}" });
    const before = read(CODE);
    expect((await run(["wrap", "--preset", "dev-safe", "--yes"])).code).toBe(2);
    expect(read(CODE)).toBe(before);
  });

  it.runIf(!isWindows)("keeps links and permissions", async () => {
    const { run, root, cwd, read } = project({ "dotfiles/mcp.json": both });
    const [target, link] = [join(root, "dotfiles", "mcp.json"), join(cwd, ".mcp.json")];
    symlinkSync(target, link);
    const { chmodSync, lstatSync } = await import("node:fs");
    chmodSync(target, 0o600);
    expect((await run(["wrap", "--preset", "dev-safe", "--yes"])).code).toBe(0);
    expect(lstatSync(link).isSymbolicLink()).toBe(true);
    expect(read("dotfiles/mcp.json")).toContain("dev-safe");
    expect(statSync(target).mode & 0o777).toBe(0o600);
    expect(statSync(`${link}.breakwater-backup`).mode & 0o777).toBe(0o600);
  });

  // Python can open a terminal without installing anything, but not on Windows.
  it.runIf(!isWindows).each([
    ["n\r", 1, "x"],
    ["\r", 0, node],
  ])("asks in a terminal, and takes %j", async (answer, code, command) => {
    const { cwd, env, servers } = project({ [CODE]: { mcpServers: { a: { command: "x" } } } });
    const script = "import os,pty,sys; sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))";
    const python = spawn("python3", ["-c", script, node, CLI, "wrap", "--preset", "dev-safe"], { cwd, env });
    let screen = "";
    python.stdout.on("data", (chunk) => (screen += chunk));
    const ended = new Promise((done) => python.on("close", done));
    await until(() => screen.includes("Apply? [Y/n]"), () => `the question, after: ${screen}`);
    expect(servers(CODE).a.command).toBe("x");
    python.stdin.write(answer);
    expect(await ended).toBe(code);
    expect(servers(CODE).a.command).toBe(command);
  });
});

describe("updating", () => {
  const { version } = JSON.parse(readFileSync("package.json", "utf8"));
  /** Older than any version of this package, and newer. */
  const [OLD, NEW] = ["0.0.0-old", "999.0.0"];
  const pinned = (at: string, ...options: string[]) => ({
    command: "npx",
    args: ["-y", `mcp-breakwater@${at}`, ...options, "--", node, SDK_SERVER, "mcp-breakwater@0.0.0-old"],
  });
  /** The CLI in a folder like npx's cache, which is how it knows that npx started it. */
  function setUp(files: Record<string, unknown>) {
    const all = project(files);
    const cli = join(all.root, "_npx", "1", "node_modules", "mcp-breakwater", "dist", "cli.js");
    mkdirSync(dirname(cli), { recursive: true });
    copyFileSync(CLI, cli);
    writeFileSync(join(dirname(dirname(cli)), "package.json"), '{"name":"mcp-breakwater","type":"module"}');
    return { ...all, npx: (...args: string[]) => all.run(args, {}, cli) };
  }

  it("changes only the version of a wrapped server, and needs no policy here", async () => {
    const own = ["--policy", "/other/policy.yaml", "--mode", "observe"];
    const { npx, read, cwd } = setUp({ [CODE]: { mcpServers: { a: { ...pinned(OLD, ...own), env: { K: "v" } } } } });
    const before = read(CODE);

    const dry = await npx("wrap", "--dry-run");
    expect(dry.stderr).toContain(`will update ${OLD} to ${version}`);
    expect(read(CODE)).toBe(before);

    const { code, stderr } = await npx("wrap", "--yes");
    expect(code, stderr).toBe(0);
    expect(stderr).toContain("Updated 1 server in Claude Code (.mcp.json).");
    expect(stderr).toContain("Restart Claude Code");
    expect(read(CODE)).toBe(before.replace(`mcp-breakwater@${OLD}`, `mcp-breakwater@${version}`));
    expect(read(`${CODE}.breakwater-backup`)).toBe(before);
    expect(existsSync(join(cwd, "policy.yaml"))).toBe(false);

    expect((await npx("wrap")).stderr).toContain("already wrapped");
  });

  it("never goes back, and leaves versions that are not fixed alone", async () => {
    const mcpServers = { newer: pinned(NEW), same: pinned(version), tag: pinned("latest"), range: pinned("^0.0.0-old"), path: { command: node, args: [CLI, "--", node] } };
    const { npx, read } = setUp({ [CODE]: { mcpServers } });
    const before = read(CODE);
    const { code, stderr } = await npx("wrap", "--yes");
    expect({ code, stderr }).toEqual({ code: 0, stderr: expect.stringContaining("Nothing to change.") });
    expect(stderr).toContain(`already wrapped, by the newer ${NEW}`);
    expect(read(CODE)).toBe(before);
  });

  it("updates only the named server, and wraps new ones with the policy given", async () => {
    const mcpServers = { a: pinned(OLD, "--preset", "pii-only"), b: pinned(OLD), c: sdk };
    const { npx, servers } = setUp({ [CODE]: { mcpServers } });
    await npx("wrap", "b", "--yes");
    expect(servers(CODE)).toEqual({ ...mcpServers, b: pinned(version) });

    // The new one needs a policy.
    const { code, stderr } = await npx("wrap", "--yes");
    expect({ code, stderr }).toEqual({ code: 2, stderr: expect.stringContaining("There is no policy.yaml here") });
    const both = await npx("wrap", "--preset", "dev-safe", "--yes");
    expect(both.stderr).toContain("Wrapped 1 server and updated 1 in Claude Code (.mcp.json).");
    expect(servers(CODE).a).toEqual(pinned(version, "--preset", "pii-only"));
    expect(servers(CODE).c.args).toEqual(["-y", `mcp-breakwater@${version}`, "--preset", "dev-safe", "--", node, SDK_SERVER]);
  });

  it("is not done by a build from source, whose version may not be on npm", async () => {
    const { run, read } = setUp({ [CODE]: { mcpServers: { a: pinned(OLD) } } });
    const before = read(CODE);
    expect((await run(["wrap", "--yes"])).stderr).toContain("Nothing to change.");
    expect(read(CODE)).toBe(before);
  });

  it("is suggested by doctor", async () => {
    const { npx } = setUp({ [CODE]: { mcpServers: { a: pinned(OLD, "--preset", "dev-safe"), b: pinned(NEW, "--preset", "dev-safe") } } });
    const { stdout, stderr } = await npx("doctor");
    const text = stdout + stderr;
    expect(text).toMatch(/warn +a, Claude Code \(\.mcp\.json\)\s+uses the older version 0\.0\.0-old\. Fix: run npx -y mcp-breakwater@latest wrap/);
    expect(text).not.toContain(`version ${NEW}`);
  });
});

describe("doctor", () => {
  const wrap = (policy: string[], { command, args = [] as string[], ...rest }: { command: string; args?: string[]; env?: object; cwd?: string }) => ({
    command: node,
    args: [CLI, ...policy, "--", command, ...args],
    ...rest,
  });
  const report = (stdout: string) => JSON.parse(stdout) as { ok: boolean; checks: { status: string; name: string; detail: string }[] };

  it("does not start servers unless it is told to", async () => {
    const mark = join(tempDir(), "started");
    const command = { command: node, args: ["-e", `require("fs").writeFileSync(${JSON.stringify(mark)}, "")`] };
    const { run } = project({ [CODE]: { mcpServers: { a: wrap(["--preset", "dev-safe"], command) } } });
    const { code, stdout } = await run(["doctor", "--json"]);
    expect(code).toBe(0);
    expect(report(stdout).checks.map(({ status, name }) => [status, name])).toEqual([
      ["ok", "preset dev-safe"],
      ["warn", "a, Claude Code (.mcp.json)"],
    ]);
    expect(existsSync(mark)).toBe(false);
    expect((await run(["doctor", "--yes"])).code).toBe(1);
    expect(existsSync(mark)).toBe(true);
  });

  it("starts servers with their own settings, and says what is not protected", async () => {
    const folder = tempDir();
    writeFileSync(join(folder, "server.mjs"), `if (process.env.TOKEN !== "t") process.exit(3);\nawait import(${JSON.stringify(`file://${isWindows ? "/" : ""}${SDK_SERVER.replaceAll("\\", "/")}`)});`);
    const own = { command: node, args: ["server.mjs"], env: { TOKEN: "t" }, cwd: folder };
    const { run } = project({
      [CODE]: {
        mcpServers: {
          own: wrap(["--preset", "dev-safe"], own),
          bare: sdk,
          remote: { url: "https://a.com" },
          variable: wrap(["--preset", "dev-safe"], { command: "${HOME}/x" }),
        },
      },
      "home/.claude.json": { mcpServers: { a: sdk, b: sdk } },
    });
    const { code, stdout } = await run(["doctor", "--yes", "--json"]);
    const { checks } = report(stdout);
    const detail = (name: string) => checks.filter((check) => check.name.startsWith(name)).map(({ status, detail }) => `${status} ${detail}`).join();
    expect(detail("own")).toBe("ok protected, started, 2 tools");
    expect(detail("bare")).toBe("warn not protected. Fix: run mcp-breakwater wrap");
    expect(detail("remote")).toContain("warn not protected: only stdio");
    expect(detail("variable")).toContain("warn protected, but not started");
    expect(detail("~/.claude.json")).toContain("warn has 2 more");
    expect(code).toBe(0);
  });

  const test = async (policy: string, options: string[] = []) => {
    const { run, home, cwd } = project({ "project/policy.yaml": policy });
    const result = await run(["doctor", "--json", ...options]);
    const log = join(home, ".mcp-breakwater", "audit.jsonl");
    return { ...result, check: report(result.stdout).checks[0]!, log: existsSync(log) ? readFileSync(log, "utf8") : undefined, cwd };
  };

  it.each([
    ["dev-safe", "extends: dev-safe", "ok valid, test secrets masked, blocked call stopped"],
    ["strict-readonly", "extends: strict-readonly", "ok valid, test secrets masked, blocked call stopped"],
    ["pii-only", "extends: pii-only", "ok valid, test secrets masked, no test call that it blocks"],
    ["one deny rule", 'defaults: { action: allow }\nrules: [{ id: a, match: { tools: ["*_rm_*"] }, action: deny }]', "ok valid, test secrets masked, blocked call stopped"],
    ["one detector", "egress_redaction: { detectors: [ssn] }", "ok valid, test secrets masked, blocked call stopped"],
    ["no masking", "egress_redaction: { enabled: false }", "warn valid, but egress_redaction is off, so nothing is masked, blocked call stopped"],
    ["observe mode", "mode: observe", "warn valid, but observe mode protects nothing"],
  ])("tests a policy with %s", async (_, policy, expected) => {
    const { code, check, log } = await test(`version: "1"\n${policy}\n`);
    expect(`${check.status} ${check.detail}`).toBe(expected);
    expect(code).toBe(0);
    // The test calls are not the user's.
    expect(log).toBe("");
  });

  it("reports a policy that is broken or missing, and a log that cannot be written", async () => {
    expect(await test("version: 2\n")).toMatchObject({ code: 2, check: { status: "fail", detail: expect.stringContaining("policy.yaml:1") } });
    expect(await test('version: "1"\ndefaults: { audit_log: "./" }\n')).toMatchObject({ code: 2, check: { status: "fail", detail: expect.stringContaining("audit log") } });
    const { run } = project();
    const { code, stdout } = await run(["doctor"]);
    expect(code).toBe(2);
    expect(stdout).toMatch(/fail +policy\s+none found\. Fix: run mcp-breakwater init/);
  });

  it("reports a config that it cannot read, and one that observes only", async () => {
    const { run } = project({
      [CODE]: { mcpServers: { a: wrap(["--preset=dev-safe", "--mode", "observe"], sdk) } },
      "project/.cursor/mcp.json": "{",
    });
    const { code, stdout } = await run(["doctor"]);
    expect(code).toBe(1);
    expect(stdout).toMatch(/fail +Cursor .*\s+.*is not valid JSON/);
    expect(stdout).toMatch(/warn +preset dev-safe\s+valid, but observe mode protects nothing/);
  });
});

it("never touches the real home folder in tests", () => {
  expect(homedir()).toContain("breakwater-home-");
});
