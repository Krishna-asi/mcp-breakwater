// Small MCP clients and a test server, for "doctor".
import { createHash } from "node:crypto";
import { once } from "node:events";
import { PassThrough, type Readable, type Writable } from "node:stream";
import { AuditLog } from "../audit/log.js";
import type { Policy } from "../policy/load.js";
import { killTree, startServer } from "../proxy/child.js";
import { LineFramer } from "../proxy/framer.js";
import { isObject, type JsonObject } from "../proxy/message.js";
import { openStdout, readChunks } from "../proxy/pipes.js";
import { runProxy } from "../proxy/proxy.js";
import type { DETECTORS } from "../policy/schema.js";
import type { Server } from "./edit.js";
import { CLI_PATH } from "./setup.js";

/** Replaced with the package version by scripts/build.mjs. */
declare const VERSION: string;

/** The first start of an npx server downloads it. */
const START_MS = 60_000;
const EXIT_MS = 3_000;
const MAX_BYTES = 10_485_760;

/** The CLI runs this command as the test server. Not for users. */
export const TEST_SERVER = "doctor-test-server";

class Client {
  readonly #waiting = new Map<number, { resolve: (message: JsonObject) => void; reject: (error: Error) => void }>();
  #count = 0;
  #ended: Error | undefined;

  constructor(readonly input: Writable, output: Readable, readonly explainEnd: () => string) {
    input.on("error", () => {});
    void this.#read(output);
  }

  request(method: string, params: object = {}): Promise<JsonObject> {
    if (this.#ended) return Promise.reject(this.#ended);
    const id = ++this.#count;
    const answer = new Promise<JsonObject>((resolve, reject) => this.#waiting.set(id, { resolve, reject }));
    this.send({ id, method, params });
    return answer;
  }

  send(message: object): void {
    this.input.write(`${JSON.stringify({ jsonrpc: "2.0", ...message })}\n`);
  }

  /** Gives up on every answer. */
  end(error: Error): void {
    this.#ended ??= error;
    for (const { reject } of this.#waiting.values()) reject(this.#ended);
    this.#waiting.clear();
  }

  async #read(output: Readable): Promise<void> {
    const framer = new LineFramer(MAX_BYTES);
    try {
      for await (const chunk of readChunks(output)) {
        for (const line of framer.push(chunk)) {
          const message: unknown = JSON.parse(line.toString() || "null");
          if (!isObject(message) || "method" in message) continue;
          const id = message["id"] as number;
          this.#waiting.get(id)?.resolve(message);
          this.#waiting.delete(id);
        }
      }
    } catch {
      // Reported as an end.
    }
    this.end(new Error(this.explainEnd()));
  }
}

/** Starts a server exactly as its client would, and says how many tools it has. Calls none of them. */
export async function listTools({ command, args, env, cwd }: Server): Promise<string> {
  let child;
  try {
    child = startServer(command, args, { env: { ...process.env, ...env }, cwd, stderr: "pipe" });
  } catch (error) {
    throw new Error(`it did not start: ${(error as Error).message}`);
  }
  let stderr = "";
  child.stderr!.on("data", (chunk) => (stderr = (stderr + chunk).slice(-4_000)));
  const lastWords = () => stderr.trim().split("\n").at(-1)?.trim().slice(0, 300);
  const client = new Client(child.stdin, child.stdout, () => `it stopped before it answered. Its last message: ${lastWords() || "none"}`);
  child.on("error", ({ message }) => client.end(new Error(`it did not start: ${message}`)));
  const timer = setTimeout(() => client.end(new Error(`it did not answer within ${START_MS / 1_000} s`)), START_MS);
  const exited = once(child, "exit").catch(() => {});
  try {
    const clientInfo = { name: "mcp-breakwater-doctor", version: VERSION };
    const started = await client.request("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo });
    let params = {};
    if (isObject(started["result"])) {
      client.send({ method: "notifications/initialized" });
      const { capabilities } = started["result"];
      if (!isObject(capabilities) || !("tools" in capabilities)) return "it has no tools";
    } else {
      // Servers that only know MCP 2026-07-28 have no handshake. Each request carries its details instead.
      const prefix = "io.modelcontextprotocol/";
      const details = { protocolVersion: "2026-07-28", clientInfo, clientCapabilities: {} };
      params = { _meta: Object.fromEntries(Object.entries(details).map(([key, value]) => [prefix + key, value])) };
    }
    const { result, error } = await client.request("tools/list", params);
    if (!isObject(result) || !Array.isArray(result["tools"])) {
      throw new Error(`it did not list its tools: ${isObject(error) ? String(error["message"]) : "unexpected answer"}`);
    }
    const count = result["tools"].length;
    return `${count}${result["nextCursor"] ? " or more" : ""} ${count === 1 ? "tool" : "tools"}`;
  } finally {
    clearTimeout(timer);
    child.stdin.end();
    const late = setTimeout(() => killTree(child, "SIGKILL"), EXIT_MS);
    if (child.pid !== undefined) await exited;
    clearTimeout(late);
  }
}

type Detector = (typeof DETECTORS)[number];

/**
 * Values that the detectors must find, put together here so that this file holds no key. They are the
 * same every time: high_entropy misses about 1 in 60 random texts, and would make a good setup look broken.
 */
function makeSamples(): Record<Detector, string> {
  const letters = (length: number, alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz") =>
    Array.from(createHash("sha512").update("mcp-breakwater doctor").digest().subarray(0, length), (byte) => alphabet[byte % alphabet.length]).join("");
  // Digits at fixed places, so that a value never happens to look like a word.
  const mixed = (length: number) => letters(length).replace(/(.{3})./g, (_, start, at) => `${start}${at % 10}`);
  const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
  return {
    email: "jane@example.com",
    phone: "415-555-0123",
    ssn: "123-45-6789",
    credit_card_luhn: "4111111111111111",
    aws_access_key: `AKIA${letters(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")}`,
    github_token: `ghp_${mixed(36)}`,
    slack_token: `xoxb-${mixed(12)}-${mixed(13)}-${mixed(24)}`,
    stripe_key: `sk_live_${mixed(24)}`,
    anthropic_key: `sk-ant-api03-${mixed(64)}${mixed(29)}AA`,
    openai_key: `sk-${mixed(48)}`,
    private_key_pem: ["-----BEGIN PRIVATE KEY-----", mixed(64), mixed(64), "-----END PRIVATE KEY-----"].join("\n"),
    jwt: [encode({ alg: "HS256", typ: "JWT" }), encode({ sub: "1234567890" }), mixed(43)].join("."),
    high_entropy: mixed(40),
  };
}

/** Runs the proxy with a policy in front of the test server, and sends it test values and a call to block. */
export async function runTestCalls(policy: Policy, blocked: object | undefined): Promise<{ unmasked: string[]; wasStopped: boolean }> {
  const stdin = new PassThrough();
  const stdout = new PassThrough();
  const audit = new AuditLog(policy, () => {});
  const running = runProxy({ command: process.execPath, args: [CLI_PATH, TEST_SERVER], policy, audit, stdin, stdout, log: () => {} });
  const done = running.catch(() => {}).then(() => stdout.end());
  const client = new Client(stdin, stdout, () => "the test server stopped");
  const timer = setTimeout(() => client.end(new Error("the test server did not answer within 30 s")), 30_000);
  try {
    const samples = makeSamples();
    const { enabled, detectors } = policy.egress_redaction;
    const echoed = JSON.stringify(await client.request("echo", samples));
    const isMissing = !echoed.includes("sent back");
    const unmasked = enabled ? detectors.filter((name) => isMissing || echoed.includes(JSON.stringify(samples[name]).slice(1, -1))) : [];

    const answer = blocked && (await client.request("tools/call", blocked));
    const { result } = await client.request("count-calls");
    return { unmasked, wasStopped: isObject(answer?.["error"]) && isObject(result) && result["calls"] === 0 };
  } finally {
    clearTimeout(timer);
    stdin.end();
    await done;
  }
}

/** Sends back what it gets, and counts the tool calls that reach it. */
export async function runTestServer(): Promise<void> {
  const stdout = openStdout();
  const framer = new LineFramer(MAX_BYTES);
  let calls = 0;
  for await (const chunk of readChunks(process.stdin)) {
    for (const line of framer.push(chunk)) {
      const { id, method, params } = JSON.parse(line.toString()) as JsonObject;
      if (method === "tools/call") calls++;
      stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id, result: { note: "sent back", params, calls } })}\n`);
    }
  }
}
