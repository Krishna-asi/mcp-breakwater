// The approval gate: the built CLI holds calls, and decisions come over its real loopback channel.
import { spawn, spawnSync } from "node:child_process";
import { mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { connect } from "node:net";
import { join, resolve } from "node:path";
import { PassThrough } from "node:stream";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { watch } from "../../src/approval/watch.js";
import { keys } from "../fixtures/fakes.js";
import { CLI, isWindows, linkFolder, ProxyProcess, tempDir, until } from "./harness.js";

const SERVER = resolve("tests/fixtures/sqlite-server.mjs");
const env = { ...process.env };
let home: string;
beforeEach(() => {
  // Both this process and the ones it starts look for the user's folder here.
  home = tempDir();
  process.env["HOME"] = process.env["USERPROFILE"] = home;
});
const running: ProxyProcess[] = [];
afterEach(async () => {
  await Promise.all(running.splice(0).map((proxy) => proxy.close()));
  Object.assign(process.env, { HOME: env["HOME"], USERPROFILE: env["USERPROFILE"] });
});

const POLICY = `version: "1"
defaults: { action: allow, approval_timeout_seconds: 30 }
rules:
  - { id: ask, match: { tools: ["send*"] }, action: require_approval }
  - { id: ask-files, match: { tools: [read_file] }, constraints: { path_jail: { arg_field: path, allowed_roots: ["./"] } }, action: require_approval }
  - { id: ask-resources, match: { resources: ["**"] }, action: require_approval }
  - { id: never, match: { tools: [send_never] }, action: deny }
`;

const runFolder = () => join(home, ".mcp-breakwater", "run");
const files = () => {
  try {
    return readdirSync(runFolder());
  } catch {
    return [];
  }
};

function start(policy = POLICY, options: string[] = []) {
  const project = join(tempDir(), "project");
  mkdirSync(project);
  writeFileSync(join(project, "policy.yaml"), policy);
  const record = join(tempDir(), "received");
  writeFileSync(record, "");
  const proxy = new ProxyProcess([process.execPath, SERVER, "none.db", record], ["--policy", join(project, "policy.yaml"), ...options], { cwd: project });
  running.push(proxy);
  return { proxy, project, received: () => readFileSync(record, "utf8").split("\n").slice(0, -1) };
}

const call = (id: number | string, args: object = {}, name = "send") => `{"jsonrpc":"2.0","id":${JSON.stringify(id)},  "method":"tools/call","params":{"name":"${name}","arguments":${JSON.stringify(args)}}}`;
const refused = (rule_id: string, reason: string) => ({ error: { code: -31002, data: { rule_id, reason } } });

/** Waits until this many calls are held, and returns their channels, oldest first. */
async function held(count = 1): Promise<{ port: number; token: string }[]> {
  await until(() => files().length === count, `${count} held calls`);
  return until(() => {
    try {
      return files().sort().map((name) => JSON.parse(readFileSync(join(runFolder(), name), "utf8")));
    } catch {
      return undefined; // Being written.
    }
  }, "readable files");
}

function http(port: number, method: string, path: string, headers: Record<string, string>): Promise<{ status: number; body: any }> {
  return new Promise((done, fail) => {
    const sent = request({ host: "127.0.0.1", port, method, path, headers, agent: false }, async (response) => {
      let text = "";
      for await (const chunk of response) text += chunk;
      done({ status: response.statusCode!, body: JSON.parse(text) });
    });
    sent.on("error", fail).end();
  });
}
const decide = async ({ port, token }: { port: number; token: string }, path: string) => (await http(port, "POST", path, { authorization: `Bearer ${token}` })).status;

describe("a call that needs approval", () => {
  it("reaches the server once, byte for byte, after an approval, while other messages pass", async () => {
    const { proxy, received } = start();
    proxy.write(`${call(1, { n: 1 })}\n${call(2, {}, "fetch")}\n`);
    await proxy.reply(2);
    const [channel] = await held();
    expect(received()).toEqual([call(2, {}, "fetch")]);
    expect(await decide(channel!, "/approve")).toBe(200);
    expect(await proxy.reply(1)).toMatchObject({ result: { content: [{ text: '"sent"' }] } });
    expect(received()).toEqual([call(2, {}, "fetch"), call(1, { n: 1 })]);
    expect(files()).toEqual([]);
    // The approval was for that call only, and its channel is gone.
    await expect(decide(channel!, "/approve")).rejects.toThrow(/ECONNREFUSED/);
    proxy.write(`${call(3, { n: 1 })}\n`);
    await held();
    expect(received()).toHaveLength(2);
  });

  it("is denied when the user rejects it, and each decision counts for its own call", async () => {
    const { proxy, received } = start();
    proxy.write(`${call(1)}\n`);
    await held();
    proxy.write(`${call("1")}\n`);
    const [first, second] = await held(2);
    expect(await decide(second!, "/reject")).toBe(200);
    expect(await proxy.reply("1")).toMatchObject(refused("ask", "approval_rejected"));
    expect(received()).toEqual([]);
    expect(await decide(first!, "/approve")).toBe(200);
    await proxy.reply(1);
    expect(received()).toEqual([call(1)]);
  });

  it("is denied when nobody answers in time", async () => {
    const { proxy, received } = start(POLICY.replace("seconds: 30", "seconds: 1"));
    const started = Date.now();
    proxy.write(`${call(1, { a: "hunter2" })}\n`);
    const reply = await proxy.reply(1);
    expect(Date.now() - started).toBeGreaterThan(900);
    expect(reply).toMatchObject(refused("ask", "approval_timeout"));
    expect(reply.error.message).toContain('"mcp-breakwater approve"');
    expect(proxy.stdout + proxy.stderr).not.toContain("hunter2");
    expect(received()).toEqual([]);
    expect(files()).toEqual([]);
  });

  it("is dropped without a reply when the client cancels it", async () => {
    const { proxy, received } = start();
    proxy.write(`${call(1)}\n`);
    await held();
    const cancel = (id: unknown) => `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":${JSON.stringify(id)}}}\n`;
    // "1" is another request than 1.
    proxy.write(cancel("1"));
    proxy.write(`${call(2, {}, "fetch")}\n`);
    await proxy.reply(2);
    expect(files()).toHaveLength(1);
    proxy.write(cancel(1));
    await until(() => files().length === 0, "the call to be dropped");
    proxy.write(`${call(3, {}, "fetch")}\n`);
    await proxy.reply(3);
    expect(proxy.messages().map(({ id }) => id)).toEqual([2, 3]);
    expect(received().join()).not.toContain('"send"');
  });

  it("is denied when the client goes away, or the proxy cannot open a channel", async () => {
    const first = start();
    first.proxy.write(`${call(1)}\n`);
    await held();
    await first.proxy.close();
    expect(first.proxy.messages()).toMatchObject([refused("ask", "approval_unavailable")]);
    expect(first.received()).toEqual([]);
    expect(files()).toEqual([]);

    rmSync(join(home, ".mcp-breakwater"), { recursive: true });
    writeFileSync(join(home, ".mcp-breakwater"), "a file where the folder should be");
    const second = start();
    second.proxy.write(`${call(1)}\n`);
    expect(await second.proxy.reply(1)).toMatchObject(refused("ask", "approval_unavailable"));
    expect(second.received()).toEqual([]);
  });

  it("cannot be replaced by another message with its id", async () => {
    const { proxy, received } = start();
    proxy.write(`${call(1)}\n`);
    const [channel] = await held();
    proxy.write(`${call(1, { other: true })}\n`);
    expect(await proxy.reply(1)).toMatchObject({ error: { code: -32600 } });
    await decide(channel!, "/approve");
    await until(() => received().length > 0, "the approved call");
    expect(received()).toEqual([call(1)]);
  });

  it("is not held if a rule denies it, and at most 20 wait at once", async () => {
    const { proxy, received } = start();
    proxy.write(`${call(0, {}, "send_never")}\n`);
    expect(await proxy.reply(0)).toMatchObject({ error: { code: -31001 } });
    for (let id = 1; id <= 21; id++) proxy.write(`${call(id)}\n`);
    expect(await proxy.reply(21)).toMatchObject(refused("ask", "approval_unavailable"));
    await held(20);
    expect(received()).toEqual([]);
  });

  it("is checked again after the approval", async () => {
    const { proxy, project, received } = start();
    proxy.write(`${call(1, { path: "later/x" }, "read_file")}\n`);
    const [channel] = await held();
    linkFolder(home, join(project, "later"));
    await decide(channel!, "/approve");
    expect(await proxy.reply(1)).toMatchObject({ error: { code: -31001, data: { reason: "path_not_allowed" } } });
    expect(received()).toEqual([]);
  });

  it("can be a resource, or anything if that is the default", async () => {
    const { proxy, received } = start();
    // Without an id, nobody would hear of the decision.
    proxy.write('{"jsonrpc":"2.0","method":"resources/read","params":{"uri":"db://a"}}\n');
    proxy.write('{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"db://b"}}\n');
    const [channel] = await held();
    const { body } = await http(channel!.port, "GET", "/", { authorization: `Bearer ${channel!.token}` });
    expect(body).toMatchObject({ name: "resources/read", rule: "ask-resources", args: '{\n  "uri": "db://b"\n}' });
    await decide(channel!, "/reject");
    expect(await proxy.reply(1)).toMatchObject(refused("ask-resources", "approval_rejected"));
    expect(received()).toEqual([]);

    const other = start('version: "1"\ndefaults: { action: require_approval }\n');
    other.proxy.write('{"jsonrpc":"2.0","id":1,"method":"tools/call"}\n');
    await decide((await held())[0]!, "/reject");
    expect(await other.proxy.reply(1)).toMatchObject(refused("default", "approval_rejected"));
  });

  it("is forwarded in observe mode", async () => {
    const { proxy, received } = start(POLICY, ["--mode", "observe"]);
    proxy.write(`${call(1)}\n`);
    await proxy.reply(1);
    expect(received()).toHaveLength(1);
    expect(files()).toEqual([]);
  });
});

describe("the channel", () => {
  it("answers only on this computer, with the right token, and not to web pages", async () => {
    const { proxy, received } = start();
    proxy.write(`${call(1)}\n${call(2)}\n`);
    const [first, second] = (await held(2)) as [{ port: number; token: string }, { port: number; token: string }];
    const good = { authorization: `Bearer ${first.token}` };
    const attempts: Record<string, string>[] = [
      {},
      { authorization: "Bearer " },
      { authorization: first.token },
      { authorization: `Bearer ${first.token}x` },
      { authorization: `Bearer ${"é".repeat(32)}`.replace(/é/g, "\u00e9") },
      { authorization: `Bearer ${second.token}` },
      { ...good, origin: "http://evil.com" },
      { ...good, origin: "null" },
      { ...good, host: "evil.com" },
      { ...good, host: `localhost:${first.port}` },
    ];
    for (const headers of attempts) {
      for (const [method, path] of [["GET", "/"], ["POST", "/approve"]] as const) {
        expect(await http(first.port, method, path, headers), JSON.stringify(headers)).toEqual({ status: 403, body: {} });
      }
    }
    for (const [method, path] of [["GET", "/approve"], ["POST", "/"], ["POST", "/approve?x"], ["PUT", "/approve"]] as const) {
      expect((await http(first.port, method, path, good)).status).toBe(404);
    }
    expect(files()).toHaveLength(2);
    expect(received()).toEqual([]);
  });

  it("survives a request that ends after the decision, and does not use it for the next call with that id", async () => {
    const { proxy, received } = start();
    proxy.write(`${call(1)}\n`);
    const [channel] = (await held()) as [{ port: number; token: string }];
    const late = ["GET /", "POST /approve"].map((action) => {
      const socket = connect(channel.port, "127.0.0.1");
      let answer = "";
      socket.on("data", (chunk) => (answer += chunk)).on("error", () => {});
      socket.write(`${action} HTTP/1.1\r\nHost: 127.0.0.1:${channel.port}\r\nAuthorization: Bearer ${channel.token}\r\n`);
      return { finish: () => socket.write("\r\n"), answer: () => answer };
    });
    // Both requests have to arrive before the decision.
    await new Promise((done) => setTimeout(done, 300));
    await decide(channel, "/reject");
    await proxy.reply(1);
    proxy.write(`${call(1, { next: true })}\n`);
    const [next] = await held();
    for (const { finish, answer } of late) {
      finish();
      await until(() => answer().includes("\r\n\r\n"), "an answer");
      expect(answer()).toMatch(/^HTTP\/1\.1 410 /);
    }
    expect(received()).toEqual([]);
    await decide(next!, "/approve");
    await until(() => received().length > 0, "the approved call");
    expect(received()).toEqual([call(1, { next: true })]);
  });

  it.runIf(!isWindows)("keeps its files from other users", async () => {
    const { proxy } = start();
    proxy.write(`${call(1)}\n`);
    await held();
    expect(statSync(runFolder()).mode & 0o777).toBe(0o700);
    expect(statSync(join(runFolder(), files()[0]!)).mode & 0o777).toBe(0o600);
  });

  it("masks secrets, and shows what could be hidden", async () => {
    const { proxy } = start();
    const args = { key: keys.github, mail: "jane@example.com", text: "a\u001b[2Jb\u202ec\u200bd", id: 5 };
    proxy.write(`${call(1, args).replace('"id":5', '"id":12345678901234567890')}\n`);
    const [channel] = await held();
    const { body } = await http(channel!.port, "GET", "/", { authorization: `Bearer ${channel!.token}` });
    expect(body.args).toBe(String.raw`{
  "key": "[REDACTED:GITHUB_TOKEN]",
  "mail": "[REDACTED:EMAIL]",
  "text": "a\u001b[2Jb\u{202e}c\u{200b}d",
  "id": "12345678901234567000 (rounded)"
}`);
    proxy.write(`${call(2, { text: "x y ".repeat(5_000) })}\n`);
    const [, long] = await held(2);
    const shown = await http(long!.port, "GET", "/", { authorization: `Bearer ${long!.token}` });
    expect(shown.body.args).toMatch(/\n\.\.\. \d+ MORE CHARACTERS ARE NOT SHOWN$/);
  });
});

/** The approve command's own code, on streams that act like a terminal. */
function terminal() {
  const input = new PassThrough();
  const output = Object.assign(new PassThrough(), { isTTY: true, columns: 200 });
  let screen = "";
  output.on("data", (chunk) => (screen += chunk));
  const done = watch(input, output);
  return { type: (text: string) => input.write(text), screen: () => screen, prompts: () => screen.split("[y/N]").length - 1, end: () => (input.end(), done) };
}

describe("mcp-breakwater approve", () => {
  it("asks about one call at a time, and only y approves", async () => {
    const { proxy, received } = start();
    const { type, screen, prompts, end } = terminal();
    proxy.write(`${call(1, { to: "Bob" })}\n`);
    await until(() => prompts() > 0, "the question");
    expect(screen()).toContain('Call:   send');
    expect(screen()).toContain("Rule:   ask");
    expect(screen()).toContain('"to": "Bob"');
    type("y\r");
    await proxy.reply(1);
    for (const [i, answer] of ["n", "", "yy", "ok"].entries()) {
      const before = prompts();
      proxy.write(`${call(10 + i)}\n`);
      await until(() => prompts() > before, "the next question");
      type(`${answer}\r`);
      expect(await proxy.reply(10 + i)).toMatchObject(refused("ask", "approval_rejected"));
    }
    expect(received()).toHaveLength(1);
    await end();
  });

  it("ignores what was typed before the question", async () => {
    const { proxy, received } = start();
    const { type, prompts, end } = terminal();
    type("y\ry");
    proxy.write(`${call(1)}\n`);
    await until(() => prompts() > 0, "the question");
    // Without a y after the question, this is a no.
    type("\r");
    expect(await proxy.reply(1)).toMatchObject(refused("ask", "approval_rejected"));
    expect(received()).toEqual([]);
    await end();
  });

  it("does not use an answer for the next call when a call expires", async () => {
    const { proxy, received } = start(POLICY.replace("seconds: 30", "seconds: 3"));
    const { type, screen, prompts, end } = terminal();
    proxy.write(`${call(1)}\n`);
    await until(() => prompts() > 0, "the question");
    await new Promise((done) => setTimeout(done, 1_500));
    proxy.write(`${call(2)}\n`);
    await until(() => screen().includes("no longer waiting"), "the notice");
    await new Promise((done) => setTimeout(done, 300));
    type("y\r");
    expect(await proxy.reply(2)).toMatchObject(refused("ask", "approval_timeout"));
    expect(received()).toEqual([]);
    await end();
  });

  it("skips and removes files of proxies that were killed", async () => {
    mkdirSync(runFolder(), { recursive: true });
    writeFileSync(join(runFolder(), "1.json"), JSON.stringify({ port: 1, token: "0".repeat(64) }));
    writeFileSync(join(runFolder(), "2.json"), "{");
    const { proxy } = start();
    const { type, prompts, end } = terminal();
    proxy.write(`${call(1)}\n`);
    await until(() => prompts() > 0, "the question");
    expect(files()).not.toContain("1.json");
    type("y\r");
    expect(await proxy.reply(1)).toMatchObject({ result: {} });
    await end();
  });

  it("refuses to take answers from a pipe", () => {
    const { status, stdout, stderr } = spawnSync(process.execPath, [CLI, "approve"], { input: "y\ny\n", encoding: "utf8" });
    expect({ status, stdout }).toEqual({ status: 2, stdout: "" });
    expect(stderr).toContain('"approve" needs a terminal');
  });

  // Python can open a terminal without installing anything, but not on Windows.
  it.runIf(!isWindows)("works in a real terminal", async () => {
    const { proxy } = start();
    const python = spawn("python3", ["-c", "import pty,sys; pty.spawn(sys.argv[1:])", process.execPath, CLI, "approve"]);
    let screen = "";
    python.stdout.on("data", (chunk) => (screen += chunk));
    try {
      proxy.write(`${call(1)}\n`);
      await until(() => screen.includes("[y/N]"), () => `the question, after: ${screen}`);
      python.stdin.write("y\r");
      expect(await proxy.reply(1)).toMatchObject({ result: {} });
      await until(() => screen.includes("Approved."), "the confirmation");
      python.stdin.write("\x03");
      await until(() => python.exitCode !== null, "Ctrl+C to stop it");
    } finally {
      python.kill();
    }
  });
});
