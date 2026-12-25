import { once } from "node:events";
import type { Readable, Writable } from "node:stream";
import { decide } from "../policy/engine.js";
import type { Policy } from "../policy/load.js";
import { createMasker } from "../redact/masker.js";
import { killTree, startServer, toExitCode } from "./child.js";
import { LineFramer, MessageTooLargeError } from "./framer.js";
import {
  checkClientLine,
  checkServerLine,
  errorReply,
  INTERNAL_ERROR,
  isRequestId,
  type JsonObject,
  POLICY_DENIED,
} from "./message.js";
import { readChunks } from "./pipes.js";

export interface ProxyOptions {
  command: string;
  args: readonly string[];
  policy: Policy;
  stdin: Readable;
  stdout: Writable;
  /** Writes one diagnostic line. Must not go to stdout. */
  log: (line: string) => void;
}

// The official SDK client kills an unresponsive server 2 s after closing its
// stdin. The proxy must have begun killing the server by then, or it is orphaned.
const EXIT_GRACE_MS = 800;
const KILL_GRACE_MS = 500;
/** How long to wait for remaining output once the server process has exited. */
const DRAIN_MS = 1_000;

const NEWLINE = Buffer.from("\n");

/** Proxies one MCP server over stdio and resolves with the exit code to use. */
export async function runProxy(options: ProxyOptions): Promise<number> {
  const { policy, stdin, stdout, log } = options;
  const { egress_redaction: redaction } = policy;
  const mask = policy.mode === "enforce" && redaction.enabled ? createMasker(redaction) : undefined;
  const child = startServer(options.command, options.args);
  const timers: NodeJS.Timeout[] = [];
  let failed = false;
  let stopping = false;
  let killing = false;

  const kill = () => {
    if (killing) return;
    killing = true;
    killTree(child, "SIGTERM");
    timers.push(setTimeout(() => killTree(child, "SIGKILL"), KILL_GRACE_MS));
  };
  const stop = () => {
    if (stopping) return;
    stopping = true;
    child.stdin.end();
    timers.push(setTimeout(kill, EXIT_GRACE_MS));
  };
  const fail = (reason: string) => {
    log(reason);
    failed = true;
    kill();
  };
  // A second signal means the user does not want to wait.
  const onSignal = () => (stopping ? kill() : stop());

  // Writing to a side that has gone away is expected during shutdown.
  child.stdin.on("error", () => {});
  stdout.on("error", stop);

  const fromClient = async (line: Buffer) => {
    const check = checkClientLine(line);
    if (!check.ok) {
      log(`Rejected a client message: ${check.reason}.`);
      if (check.reply) {
        await writeLine(stdout, errorReply(check.id, check.code, `mcp-breakwater: ${check.reason}`));
      }
      return;
    }
    const decision = policy.mode === "enforce" ? decide(policy, check.message) : undefined;
    if (!decision || decision.action === "allow") return writeLine(child.stdin, line);
    const { message, rule_id, reason } = decision;
    log(message);
    const { id } = check.message;
    if (isRequestId(id)) await writeLine(stdout, errorReply(id, POLICY_DENIED, message, { rule_id, reason }));
  };
  const fromServer = async (line: Buffer) => {
    const check = checkServerLine(line);
    if (!check.ok) return log(`Dropped ${line.length} bytes from the server's stdout: ${check.reason}.`);
    let masked: string;
    try {
      masked = mask ? mask(check.text) : check.text;
    } catch {
      return withhold(check.message);
    }
    await writeLine(stdout, masked === check.text ? line : Buffer.from(masked));
  };
  /** Sends an error in place of a server message that could not be masked, to the side that waits for an answer. */
  const withhold = async ({ id, ...message }: JsonObject) => {
    log("Withheld a server message: it could not be checked for sensitive data.");
    if (!isRequestId(id)) return;
    const reason = "a message from the server could not be checked for sensitive data, so it was withheld";
    const error = errorReply(id, INTERNAL_ERROR, `mcp-breakwater: ${reason}`);
    if ("result" in message || "error" in message) return writeLine(stdout, error);
    // The server's own request. Waiting here could block both sides: it may read this only after we read its output.
    void writeLine(child.stdin, error);
  };

  const pump = async (name: string, source: Readable, handle: (line: Buffer) => Promise<void>) => {
    try {
      await forEachLine(source, policy.defaults.max_message_bytes, handle);
    } catch (error) {
      if (error instanceof MessageTooLargeError) {
        fail(`Stopping: a ${name} ${error.message}.`);
      } else if (!stopping && child.exitCode === null) {
        fail(`Stopping: reading from the ${name} failed.`);
      }
    }
  };

  const signals: NodeJS.Signals[] = ["SIGINT", "SIGTERM", "SIGHUP"];
  for (const signal of signals) process.on(signal, onSignal);
  try {
    const exited = waitForExit(child);
    void pump("client", stdin, fromClient).then(stop);
    const drained = pump("server", child.stdout, fromServer);

    const exitCode = await exited;
    // A surviving grandchild can hold the pipe open, so do not wait forever.
    await Promise.race([
      drained,
      new Promise((resolve) => timers.push(setTimeout(resolve, DRAIN_MS))),
    ]);
    if (killing) killTree(child, "SIGKILL");
    return failed ? 1 : exitCode;
  } finally {
    for (const timer of timers) clearTimeout(timer);
    for (const signal of signals) process.off(signal, onSignal);
  }
}

function waitForExit(child: ReturnType<typeof startServer>): Promise<number> {
  return new Promise((resolve, reject) => {
    child.once("exit", (code, signal) => resolve(toExitCode(code, signal)));
    child.once("error", reject);
  });
}

async function forEachLine(
  source: Readable,
  maxBytes: number,
  handle: (line: Buffer) => Promise<void>,
): Promise<void> {
  const framer = new LineFramer(maxBytes);
  for await (const chunk of readChunks(source)) {
    for (const line of framer.push(chunk)) {
      if (!isBlank(line)) await handle(line);
    }
  }
  const last = framer.end();
  if (last && !isBlank(last)) await handle(last);
}

function isBlank(line: Buffer): boolean {
  return line.length === 0 || (line.length === 1 && line[0] === 0x0d);
}

/** Writes a line in one piece and waits if the reader is slower than we are. */
async function writeLine(target: Writable, line: Buffer): Promise<void> {
  if (!target.writable) return;
  if (target.write(Buffer.concat([line, NEWLINE]))) return;

  const done = new AbortController();
  const { signal } = done;
  try {
    await Promise.race([once(target, "drain", { signal }), once(target, "close", { signal })]);
  } catch {
    // The target failed; its own error handler deals with that.
  } finally {
    done.abort();
  }
}
