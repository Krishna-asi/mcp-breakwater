// The audit log: the built CLI writes it, and its audit command reads it.
import { spawnSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { keys } from "../fixtures/fakes.js";
import { CLI, isWindows, MOCK_SERVER, ProxyProcess, tempDir, until } from "./harness.js";

const SQLITE_SERVER = resolve("tests/fixtures/sqlite-server.mjs");
const POLICY = `version: "1"
defaults: { action: allow, audit_log: logs/audit.jsonl, approval_timeout_seconds: 1 }
rules:
  - { id: no-drop, match: { tools: ["drop*"] }, action: deny }
  - { id: ask, match: { tools: ["send*"] }, action: require_approval }
`;
const running: ProxyProcess[] = [];
afterEach(async () => void (await Promise.all(running.splice(0).map((proxy) => proxy.close()))));

function start({ policy = POLICY, options = [] as string[], server = SQLITE_SERVER } = {}) {
  const folder = tempDir();
  const file = join(folder, "policy.yaml");
  writeFileSync(file, policy);
  const received = join(folder, "received");
  writeFileSync(received, "");
  const command = server === MOCK_SERVER ? [server, "--record", received] : [server, "none.db", received];
  const proxy = new ProxyProcess([process.execPath, ...command], ["--policy", file, ...options]);
  running.push(proxy);
  const log = join(folder, "logs", "audit.jsonl");
  const text = () => (existsSync(log) ? readFileSync(log, "utf8") : "");
  return {
    proxy,
    file,
    log,
    text,
    received: () => readFileSync(received, "utf8").split("\n").slice(0, -1),
    records: () => text().split("\n").filter(Boolean).map((line) => JSON.parse(line)),
  };
}

const call = (id: unknown, name: string, args = "{}") =>
  `{"jsonrpc":"2.0","id":${JSON.stringify(id)},"method":"tools/call","params":{"name":${JSON.stringify(name)}, "arguments": ${args} }}\n`;
const raw = (text: string) => `{"jsonrpc":"2.0","method":"raw","params":{"base64":"${Buffer.from(text).toString("base64")}"}}\n`;
const hash = (text: string) =>
  createHmac("sha256", Buffer.from(readFileSync(join(homedir(), ".mcp-breakwater", "audit.key"), "utf8"), "hex")).update(text).digest("hex");
const brief = (records: any[]) => records.map(({ action, tool, rule_id, redactions_count: n }) => `${action} ${tool} ${rule_id} ${n}`);

describe("the log", () => {
  it("has one complete line per call, without arguments or responses", async () => {
    const { proxy, records, text } = start();
    const args = `{"url":"https://a.com/jane@example.com",  "n":12345678901234567890}`;
    proxy.write(call(1, "fetch", args));
    await proxy.reply(1);
    proxy.write(call(2, "drop_table", '{"name":"hunter2"}'));
    await proxy.reply(2);
    const [first, second] = records();
    expect(Object.keys(first)).toEqual(["timestamp", "mode", "tool", "action", "rule_id", "redactions_count", "latency_ms", "args_sha256"]);
    expect(first).toMatchObject({ mode: "enforce", tool: "fetch", action: "allow", rule_id: "default", redactions_count: 1, args_sha256: hash(args) });
    expect(second).toMatchObject({ tool: "drop_table", action: "deny", rule_id: "no-drop", redactions_count: 0, args_sha256: hash('{"name":"hunter2"}') });
    expect(first.timestamp).toBe(new Date(first.timestamp).toISOString());
    expect(first.latency_ms).toBeGreaterThan(0);
    expect(text()).not.toMatch(/jane|hunter2|a\.com|1234567/);
    // The same number once rounded, but not the same call.
    proxy.write(call(3, "fetch", args.replace("7890", "7891")));
    await proxy.reply(3);
    expect(records()[2].args_sha256).not.toBe(first.args_sha256);
  });

  it("covers resources, and leaves out other messages unless they are masked or blocked", async () => {
    const { proxy, records } = start({ server: MOCK_SERVER });
    proxy.write('{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n');
    proxy.write('{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"db://secret"}}\n');
    proxy.write('{"jsonrpc":"2.0","method":"resources/read","params":{"uri":"db://b"}}\n');
    proxy.write(raw('{"jsonrpc":"2.0","method":"notifications/message","params":{"data":"jane@example.com bob@example.com"}}\n'));
    proxy.write(raw('{"jsonrpc":"2.0","id":99,"result":{"x":"jane@example.com"}}\n'));
    proxy.write("{broken\n");
    proxy.write(call(3, "keyless").replace('"id":3,', ""));
    proxy.write(call(4, "twice").replace('"method"', '"method":"x","method"'));
    // Not argv: its answer has the path of a temp folder, which is masked on macOS.
    proxy.write('{"jsonrpc":"2.0","id":5,"method":"stderr","params":{"text":"end"}}\n');
    await proxy.reply(5);
    await proxy.close();
    expect(brief(records()).sort()).toEqual([
      "allow (unknown request) default 1",
      "allow notifications/message default 2",
      "allow resources/read default 0",
      "allow resources/read default 0",
      "deny (invalid message) default 0",
      "deny (invalid message) default 0",
      "deny keyless default 0",
    ]);
    expect(records().map((record) => record.args_sha256).filter(Boolean).sort()).toEqual(['"db://secret"', '"db://b"', "{}"].map(hash).sort());
  });

  it("records calls that the server never answers, that are cancelled, or that share an id", async () => {
    const { proxy, records } = start({ server: MOCK_SERVER });
    const cancel = (id: number) => `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":${id}}}\n`;
    proxy.write(call(1, "first") + call(1, "second") + call(2, "third") + cancel(2) + call("2", "fourth"));
    // These two do not wait for the proxy to end.
    await until(() => records().length === 2, "two records");
    expect(brief(records())).toEqual(["allow first default 0", "allow third default 0"]);
    await proxy.close();
    expect(brief(records()).sort()).toEqual(["first", "fourth", "second", "third"].map((name) => `allow ${name} default 0`));
  });

  it("records what became of a call that needs approval", async () => {
    const { proxy, records } = start({ policy: POLICY.replace("approval_timeout_seconds: 1", "approval_timeout_seconds: 4") });
    const run = join(homedir(), ".mcp-breakwater", "run");
    const decide = async (path: string) => {
      const channel = await until(() => {
        try {
          return JSON.parse(readFileSync(join(run, readdirSync(run)[0]!), "utf8"));
        } catch {
          return undefined;
        }
      }, "a held call");
      await new Promise((done) =>
        request({ host: "127.0.0.1", port: channel.port, method: "POST", path, headers: { authorization: `Bearer ${channel.token}` } }, done).end(),
      );
    };
    proxy.write(call(1, "send"));
    await new Promise((done) => setTimeout(done, 3_000));
    await decide("/approve");
    await proxy.reply(1);
    proxy.write(call(2, "send"));
    await decide("/reject");
    await proxy.reply(2);
    proxy.write(call(3, "send"));
    await proxy.reply(3);
    proxy.write(`${call(4, "send")}{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":4}}\n`);
    await until(() => records().length === 4, "four records");
    proxy.write(call(5, "send"));
    await until(() => proxy.stderr.split("waits for approval").length === 6, "the fifth call");
    await proxy.close();
    expect(brief(records())).toEqual(["approved", "rejected", "timeout", "cancelled", "deny"].map((action) => `${action} send ask 0`));
    // Waiting for the user is not the proxy's time. The first call waited 3 s and the third 4 s, which is
    // much longer than a busy machine needs for the rest.
    for (const { latency_ms } of records()) expect(latency_ms).toBeLessThan(2_900);
  });

  it("says what observe mode would have done, and still forwards everything", async () => {
    const { proxy, records } = start({ options: ["--mode", "observe"] });
    proxy.write(call(1, "drop") + call(2, "send") + call(3, "fetch", '{"url":"jane@example.com 415-555-0123"}'));
    const reply = await proxy.reply(3);
    expect(reply.result.content[0].text).toContain("jane@example.com 415-555-0123");
    expect(brief(records())).toEqual(["would_deny drop no-drop 0", "would_require_approval send ask 0", "allow fetch default 2"]);
    expect(records()[0].mode).toBe("observe");
  });

  it("masks secrets in a tool's name, and shortens it", async () => {
    const { proxy, records, text } = start();
    proxy.write(call(1, `drop ${keys.github}`) + call(2, "drop ".repeat(1_000)));
    await proxy.reply(2);
    expect(records()[0].tool).toBe("drop [REDACTED:GITHUB_TOKEN]");
    expect(records()[1].tool).toHaveLength(200);
    expect(text()).not.toContain(keys.github);
  });

  it("counts the time to mask a response, and says if it was withheld", async () => {
    // V8 gives up on this pattern after about a million characters, and throws.
    const policy = `${POLICY}egress_redaction:\n  custom_patterns:\n    - { id: fails, regex: '^(?:(x)|(y)|(a)|(b)|(c)|(d))+z' }\n`;
    const { proxy, records } = start({ policy, server: MOCK_SERVER });
    const big = (text: string) => `${JSON.stringify({ jsonrpc: "2.0", method: "big", params: { text: `${text}\n` } })}\n`;
    proxy.write(call(1, "slow") + big('{"jsonrpc":"2.0","id":1,"result":{"a":"- <big>"}}'));
    expect(await proxy.reply(1)).toHaveProperty("result");
    proxy.write(call(2, "huge") + big('{"jsonrpc":"2.0","id":2,"result":{"a":"<big>"}}'));
    expect(await proxy.reply(2)).toHaveProperty("error");
    proxy.write(call(3, "x".repeat(9_000_000)));
    proxy.write(call(4, "drop"));
    await proxy.reply(4);
    await proxy.close();
    expect(brief(records())).toEqual([
      "allow slow default 0",
      "withheld huge default 0",
      "deny drop no-drop 0",
      "allow (name could not be masked) default 0",
    ]);
    expect(records()[0].latency_ms).toBeGreaterThan(50);
  });

  it("only grows, also when several proxies share it", async () => {
    const folder = tempDir();
    const log = join(folder, "audit.jsonl");
    writeFileSync(log, "older line\n");
    const policy = POLICY.replace("logs/audit.jsonl", JSON.stringify(log));
    const proxies = Array.from({ length: 4 }, () => start({ policy }).proxy);
    for (const proxy of proxies) for (let id = 1; id <= 50; id++) proxy.write(call(id, "drop"));
    await Promise.all(proxies.map((proxy) => proxy.reply(50)));
    const [first, ...rest] = readFileSync(log, "utf8").split("\n").slice(0, -1);
    expect(first).toBe("older line");
    expect(rest).toHaveLength(200);
    for (const line of rest) expect(JSON.parse(line).action).toBe("deny");
  });

  it.runIf(!isWindows)("keeps its files from other users", async () => {
    const { proxy, log } = start();
    proxy.write(call(1, "drop"));
    await proxy.reply(1);
    expect(statSync(log).mode & 0o777).toBe(0o600);
    expect(statSync(join(homedir(), ".mcp-breakwater", "audit.key")).mode & 0o777).toBe(0o600);
  });
});

describe("a log that cannot be written", () => {
  it.each([
    ["enforce", []],
    ["observe", ["--mode", "observe"]],
  ])("stops the proxy from starting in %s mode", async (_, options) => {
    const { proxy, received } = start({ policy: POLICY.replace("logs/audit.jsonl", '"./"'), options });
    expect(await proxy.exit).toBe(2);
    expect(proxy.stderr).toMatch(/Cannot write the audit log ".*" \(E\w+\)\.\n.*Fix: /);
    expect(received()).toEqual([]);
  });

  it("stops the proxy if the key is damaged", async () => {
    const key = join(homedir(), ".mcp-breakwater", "audit.key");
    const before = existsSync(key) ? readFileSync(key) : undefined;
    mkdirSync(join(homedir(), ".mcp-breakwater"), { recursive: true });
    writeFileSync(key, "abc");
    try {
      const { proxy } = start();
      expect(await proxy.exit).toBe(2);
      expect(proxy.stderr).toContain("Fix: delete the file, and a new key is created.");
    } finally {
      if (before) writeFileSync(key, before);
      else rmSync(key);
    }
  });

  /** Puts a folder where the log was, which no write survives. */
  const breakLog = (log: string) => {
    renameSync(log, `${log}.old`);
    mkdirSync(log);
  };

  it("denies later calls, but nothing else, until it can be written again", async () => {
    const { proxy, log, text, received, records } = start();
    proxy.write(call(1, "fetch"));
    await proxy.reply(1);
    breakLog(log);
    // This one already ran when its line fails.
    proxy.write(call(2, "fetch"));
    expect(await proxy.reply(2)).toHaveProperty("result");
    proxy.write(call(3, "fetch"));
    expect(await proxy.reply(3)).toMatchObject({ error: { code: -31001, data: { rule_id: "default", reason: "audit_unavailable" } } });
    proxy.write('{"jsonrpc":"2.0","id":4,"method":"tools/list"}\n');
    expect(await proxy.reply(4)).toHaveProperty("result");
    expect(received()).toHaveLength(3);
    const reports = () => proxy.stderr.split("Cannot write the audit log").length - 1;
    await until(() => reports() > 0, "the report on stderr");
    expect(reports()).toBe(1);

    rmSync(log, { recursive: true });
    // Its own line is the first that can be written again.
    proxy.write(call(5, "fetch"));
    expect(await proxy.reply(5)).toHaveProperty("error");
    proxy.write(call(6, "fetch"));
    expect(await proxy.reply(6)).toHaveProperty("result");
    expect(brief(records())).toEqual(["deny fetch default 0", "allow fetch default 0"]);
    // In case the write that failed left half a line.
    expect(text()).toMatch(/^\n\{.*\}\n\{.*\}\n$/);
  });

  it("denies a call that is approved after the log broke", async () => {
    const { proxy, log, received } = start({ policy: POLICY.replace("seconds: 1", "seconds: 20") });
    const run = join(homedir(), ".mcp-breakwater", "run");
    proxy.write(call(1, "send"));
    const { port, token } = await until(() => {
      try {
        return JSON.parse(readFileSync(join(run, readdirSync(run)[0]!), "utf8"));
      } catch {
        return undefined;
      }
    }, "a held call");
    breakLog(log);
    proxy.write(call(2, "drop"));
    await proxy.reply(2);
    request({ host: "127.0.0.1", port, method: "POST", path: "/approve", headers: { authorization: `Bearer ${token}` } }).end();
    expect(await proxy.reply(1)).toMatchObject({ error: { data: { reason: "audit_unavailable" } } });
    expect(received()).toEqual([]);
  });

  it("does not stop calls in observe mode", async () => {
    const { proxy, log } = start({ options: ["--mode", "observe"] });
    proxy.write(call(1, "fetch"));
    await proxy.reply(1);
    breakLog(log);
    for (const id of [2, 3]) {
      proxy.write(call(id, "fetch"));
      expect(await proxy.reply(id)).toHaveProperty("result");
    }
    await proxy.close();
    expect(proxy.stderr).toContain("Calls are missing from it.");
  });
});

describe("mcp-breakwater audit", () => {
  const audit = (...args: string[]) => spawnSync(process.execPath, [CLI, "audit", ...args], { encoding: "utf8" });
  const record = (tool: string, action: string, count = 0) =>
    `{"timestamp":"2026-12-25T10:00:00.000Z","mode":"enforce","tool":${JSON.stringify(tool)},"action":"${action}","rule_id":"default","redactions_count":${count},"latency_ms":1.25,"args_sha256":null}`;
  const write = (...lines: string[]) => {
    const folder = tempDir();
    writeFileSync(join(folder, "p.yaml"), 'version: "1"\ndefaults: { audit_log: a.jsonl }\n');
    appendFileSync(join(folder, "a.jsonl"), lines.map((line) => `${line}\n`).join(""));
    return ["--policy", join(folder, "p.yaml")];
  };

  it("prints a table, without characters that could change the terminal", () => {
    const { status, stdout, stderr } = audit(...write(record("query", "allow", 12), record("a\u001b[2J\nb\u202e", "deny")));
    expect({ status, stderr }).toEqual({ status: 0, stderr: "" });
    expect(stdout.split("\n").map((line) => line.split(/ {2,}/))).toEqual([
      ["TIME (UTC)", "ACTION", "TOOL", "RULE", "MASKED", "MS"],
      ["2026-12-25 10:00:00", "allow", "query", "default", "12", "1.3"],
      ["2026-12-25 10:00:00", "deny", String.raw`a\u{1b}[2J\nb\u{202e}`, "default", "0", "1.3"],
      [""],
    ]);
  });

  it("shows a call whose name has a line separator in it", () => {
    const { stdout, stderr } = audit(...write(record("a\u2028b", "deny")));
    expect(stdout).toContain(String.raw`a\u{2028}b`);
    expect(stderr).toBe("");
  });

  it("filters", () => {
    const actions = ["allow", "deny", "approved", "rejected", "timeout", "cancelled", "withheld", "would_deny", "would_require_approval"];
    const policy = write(...actions.map((action) => record(action, action)), record("masked", "allow", 1));
    const tools = (...args: string[]) => audit(...policy, "--json", ...args).stdout.split("\n").filter(Boolean).map((line) => JSON.parse(line).tool);
    const blocked = ["deny", "rejected", "timeout", "withheld", "would_deny", "would_require_approval"];
    expect(tools()).toEqual([...actions, "masked"]);
    expect(tools("--blocked")).toEqual(blocked);
    expect(tools("--redacted")).toEqual(["masked"]);
    expect(tools("--blocked", "--redacted")).toEqual([...blocked, "masked"]);
    expect(tools("--blocked", "--tail", "2")).toEqual(["would_deny", "would_require_approval"]);
  });

  it("keeps the newest lines of a long log", () => {
    const policy = write(...Array.from({ length: 5_000 }, (_, i) => record(`t${i}`, "allow")));
    const { stdout } = audit(...policy, "--json", "--tail", "3");
    expect(stdout.match(/"t\d+"/g)).toEqual(['"t4997"', '"t4998"', '"t4999"']);
  });

  it("skips damaged lines and says so", () => {
    const { stdout, stderr } = audit(...write("{half", record("query", "allow"), "null", '{"tool":"x"}', "", record("x", "erased")), "--json");
    expect(stdout).toBe(`${record("query", "allow")}\n`);
    expect(stderr).toContain("Skipped 4 damaged lines");
  });

  it("explains an empty or missing log, and wrong options", () => {
    const policy = write();
    expect(audit(...policy)).toMatchObject({ status: 0, stdout: "", stderr: expect.stringContaining("Nothing to show") });
    rmSync(policy[1]!.replace("p.yaml", "a.jsonl"));
    expect(audit(...policy)).toMatchObject({ status: 0, stdout: "", stderr: expect.stringContaining("There is no audit log") });
    for (const wrong of [["--tail", "0"], ["--tail", "x"], ["--tail"], ["--nope"], ["extra"], ["--policy", "missing.yaml"]]) {
      const { status, stdout, stderr } = audit(...wrong);
      expect({ wrong, status, stdout }).toEqual({ wrong, status: 2, stdout: "" });
      expect(stderr).toContain("Fix: ");
    }
  });

  it("reads what the proxy wrote to the usual place", async () => {
    const proxy = new ProxyProcess([process.execPath, MOCK_SERVER], ["--preset", "strict-readonly"]);
    proxy.write(call(1, "usual_place"));
    await proxy.reply(1);
    await proxy.close();
    expect(audit("--blocked", "--tail", "1").stdout).toMatch(/deny +usual_place +default +0 +\d+\.\d\n$/);
  });
});
