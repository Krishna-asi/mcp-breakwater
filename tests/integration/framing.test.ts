import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ProxyProcess, tempDir } from "./harness.js";

const sha256 = (text: string) => createHash("sha256").update(text).digest("hex");

describe("client to server", () => {
  it("forwards each message byte for byte", async () => {
    const proxy = ProxyProcess.mock();
    // Spacing, escapes and an integer above 2^53 would all change if re-serialized.
    const line = String.raw`{ "jsonrpc":"2.0", "id":1, "method":"echo", "params":{"n":12345678901234567890,"s":"\u00e9 é 👋"} }`;
    proxy.write(`${line}\n`);
    expect((await proxy.reply(1)).result.sha256).toBe(sha256(line));
  });

  it("handles a message split inside a multi-byte character", async () => {
    const proxy = ProxyProcess.mock();
    const line = '{"jsonrpc":"2.0","id":1,"method":"echo","params":{"s":"日本 👋"}}';
    const bytes = Buffer.from(`${line}\n`);
    const middle = bytes.indexOf(Buffer.from("👋")) + 2;
    proxy.write(bytes.subarray(0, middle));
    await new Promise((done) => setTimeout(done, 50));
    proxy.write(bytes.subarray(middle));
    expect((await proxy.reply(1)).result).toEqual({ params: { s: "日本 👋" }, sha256: sha256(line) });
  });

  it("keeps order when many messages arrive in one chunk", async () => {
    const proxy = ProxyProcess.mock();
    const ids = Array.from({ length: 500 }, (_, i) => i);
    proxy.write(ids.map((id) => `{"jsonrpc":"2.0","id":${id},"method":"echo"}\n`).join(""));
    await proxy.reply(499);
    expect(proxy.messages().map((message) => message.id)).toEqual(ids);
  });

  it("answers a last message that has no newline before stdin closes", async () => {
    const proxy = ProxyProcess.mock();
    await proxy.request(1, "echo"); // The server is up.
    proxy.write('{"jsonrpc":"2.0","id":2,"method":"echo"}');
    expect(await proxy.close()).toBe(0);
    expect(proxy.messages()).toMatchObject([{ id: 1 }, { id: 2 }]);
  });

  it("answers rejected messages itself and never sends them to the server", async () => {
    const record = join(tempDir(), "received");
    const proxy = ProxyProcess.mock("--record", record);
    const bad = [
      "not json secret-value",
      '[{"jsonrpc":"2.0","id":2,"method":"echo"}]',
      '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"safe","name":"secret-value"}}',
      '{"jsonrpc":"2.0","method":"tools/call","params":{"name":"secret-value"}}',
    ];
    proxy.write(`${bad.join("\n")}\n`);
    const good = '{"jsonrpc":"2.0","id":4,"method":"echo"}';
    proxy.write(`${good}\n`);
    await proxy.reply(4);

    expect(readFileSync(record, "utf8")).toBe(`${good}\n`);
    expect(proxy.messages().map(({ id, error }) => [id, error?.code])).toEqual([
      [null, -32700],
      [null, -32600],
      [3, -32600],
      [4, undefined],
    ]);
    await proxy.close();
    expect(proxy.stdout.toString() + proxy.stderr).not.toContain("secret-value");
  });
});

describe("server to client", () => {
  it("reassembles a response written one byte at a time", async () => {
    const proxy = ProxyProcess.mock();
    const text = "añ日👩‍👩‍👧";
    expect((await proxy.request(1, "fragmented", { text })).result.text).toBe(text);
  });

  it("forwards responses byte for byte", async () => {
    const proxy = ProxyProcess.mock();
    const line = String.raw`{ "id":9, "jsonrpc":"2.0", "result":{"n":12345678901234567890,"s":"\u00e9"} }` + "\n";
    proxy.write(`{"jsonrpc":"2.0","id":1,"method":"raw","params":{"base64":"${Buffer.from(line).toString("base64")}"}}\n`);
    await proxy.reply(9);
    expect(proxy.stdout.toString()).toBe(line);
  });

  it("drops non-JSON output without repeating it", async () => {
    const proxy = ProxyProcess.mock();
    const noise = 'Listening, token=secret-value\n{"level":"info","msg":"secret-value"}\n';
    proxy.write(`{"jsonrpc":"2.0","id":1,"method":"raw","params":{"base64":"${Buffer.from(noise).toString("base64")}"}}\n`);
    await proxy.request(2, "echo");
    expect(proxy.messages().map((message) => message.id)).toEqual([2]);
    await proxy.close();
    expect(proxy.stderr).toContain("Dropped 29 bytes");
    expect(proxy.stderr).not.toContain("secret-value");
  });

  it("passes the server's stderr to stderr only", async () => {
    const proxy = ProxyProcess.mock();
    await proxy.request(1, "stderr", { text: "server diagnostics" });
    await proxy.close();
    expect(proxy.stderr).toContain("server diagnostics");
    expect(proxy.messages()).toHaveLength(1);
  });

  it("delivers 20 MB intact to a client that reads slowly", async () => {
    const proxy = ProxyProcess.mock();
    proxy.process.stdout!.pause();
    proxy.write('{"jsonrpc":"2.0","id":"f","method":"flood","params":{"count":200,"size":100000}}\n');
    await new Promise((done) => setTimeout(done, 500));
    proxy.process.stdout!.resume();
    await proxy.reply("f-199");
    expect(proxy.messages().map((message) => message.id)).toEqual(Array.from({ length: 200 }, (_, i) => `f-${i}`));
    expect(proxy.stdout).toHaveLength(200 * 100_000);
  });

  // On Windows, a write of 64 to 128 KB can vanish if it meets a read that is being cancelled (see pipes.ts).
  // This client is busy for a varying time after each message, which exposes that on both sides of the proxy.
  it("loses nothing when the client reads at an uneven pace", async () => {
    const proxy = ProxyProcess.mock();
    const ids = Array.from({ length: 2_000 }, (_, i) => `f-${i}`);
    proxy.write(`{"jsonrpc":"2.0","id":"f","method":"flood","params":{"count":${ids.length},"size":70000}}\n`);
    const reading = (async () => {
      let messages = 0;
      for await (const chunk of proxy.process.stdout!) {
        if (!chunk.includes(10)) continue;
        const busyUntil = performance.now() + (messages++ % 100) * 0.006;
        while (performance.now() < busyUntil);
      }
    })();
    await proxy.reply(ids.at(-1)!);
    expect(proxy.messages().map((message) => message.id)).toEqual(ids);
    await proxy.close();
    await reading;
  });
});

describe("message size limit", () => {
  const overLimit = 11 * 1024 * 1024;

  it("stops when the client exceeds it", async () => {
    const record = join(tempDir(), "received");
    const proxy = ProxyProcess.mock("--record", record);
    proxy.process.stdin!.on("error", () => {});
    proxy.write(`{"jsonrpc":"2.0","id":1,"method":"${"x".repeat(overLimit)}"}\n`);
    expect(await proxy.exit).toBe(1);
    expect(proxy.stderr).toContain("client message is larger than");
    expect(existsSync(record)).toBe(false);
  });

  it("stops when the server exceeds it", async () => {
    const proxy = ProxyProcess.mock();
    proxy.write(`{"jsonrpc":"2.0","id":1,"method":"flood","params":{"count":1,"size":${overLimit}}}\n`);
    expect(await proxy.exit).toBe(1);
    expect(proxy.stderr).toContain("server message is larger than");
    expect(proxy.stdout).toHaveLength(0);
  });
});
