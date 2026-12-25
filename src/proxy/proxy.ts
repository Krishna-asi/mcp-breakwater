import { once } from "node:events";
import type { Readable, Writable } from "node:stream";
import { ApprovalGate, type Outcome } from "../approval/gate.js";
import { decide, explainBlock } from "../policy/engine.js";
import type { Policy } from "../policy/load.js";
import { createMasker } from "../redact/masker.js";
import { killTree, startServer, toExitCode } from "./child.js";
import { LineFramer, MessageTooLargeError } from "./framer.js";
import {
  checkClientLine,
  checkServerLine,
  errorReply,
  INTERNAL_ERROR,
  INVALID_REQUEST,
  isObject,
  isRequestId,
  type JsonObject,
  NOT_APPROVED,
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

const NOT_APPROVED_BECAUSE: Record<Exclude<Outcome, "approved" | "cancelled">, string> = {
  rejected: "the user rejected this call.",
  timeout: 'nobody approved this call in time. The user can run "mcp-breakwater approve" in a terminal before the next try.',
  unavailable: "this call needs approval, and it could not be asked for.",
};

const notApproved = (rule_id: string, outcome: keyof typeof NOT_APPROVED_BECAUSE) => ({
  rule_id,
  reason: `approval_${outcome}`,
  message: explainBlock(rule_id, NOT_APPROVED_BECAUSE[outcome]),
});

const NEWLINE = Buffer.from("\n");

/** Proxies one MCP server over stdio and resolves with the exit code to use. */
export async function runProxy(options: ProxyOptions): Promise<number> {
  const { policy, stdin, stdout, log } = options;
  const { egress_redaction: redaction } = policy;
  const mask = policy.mode === "enforce" && redaction.enabled ? createMasker(redaction) : undefined;
  const child = startServer(options.command, options.args);
  const gate = new ApprovalGate(policy);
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
    gate.close();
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
    const { id, method, params } = check.message;
    // The server never saw a held call, so it has nothing to cancel.
    if (method === "notifications/cancelled" && isObject(params) && gate.has(toKey(params["requestId"]))) {
      return gate.cancel(toKey(params["requestId"]));
    }
    if (isRequestId(id) && gate.has(toKey(id))) {
      log("Rejected a client message: its id belongs to a call that waits for approval.");
      return writeLine(stdout, errorReply(id, INVALID_REQUEST, "mcp-breakwater: this id is already in use"));
    }
    const decision = policy.mode === "enforce" ? decide(policy, check.message) : undefined;
    if (!decision || decision.action === "allow") return writeLine(child.stdin, line);
    if (decision.action === "deny") return refuse(id, POLICY_DENIED, decision);
    const rule = decision.rule_id;
    // Not awaited, so that other messages, and the one that cancels this call, still get through.
    void hold(line, check.message, rule).catch(() => refuse(id, NOT_APPROVED, notApproved(rule, "unavailable")));
  };
  const refuse = async (id: unknown, code: number, denial: { rule_id: string; reason: string; message: string }) => {
    const { message, rule_id, reason } = denial;
    log(message);
    if (isRequestId(id)) await writeLine(stdout, errorReply(id, code, message, { rule_id, reason }));
  };
  /** Forwards a call once it is approved. */
  const hold = async (line: Buffer, message: JsonObject, rule: string) => {
    const { id, method, params } = message;
    const { name, uri, arguments: args } = isObject(params) ? params : {};
    const call = method === "tools/call" ? { name: String(name), rule, args } : { name: method as string, rule, args: { uri } };
    log(`A call waits for approval, as rule '${rule}' asks. Run "mcp-breakwater approve" in a terminal.`);
    // Nobody waits for the answer to a message without an id, so nobody could cancel it either.
    const outcome = isRequestId(id) ? await gate.hold(toKey(id), call) : "unavailable";
    if (outcome === "cancelled") return log("A call was cancelled while it waited for approval.");
    if (outcome !== "approved") return refuse(id, NOT_APPROVED, notApproved(rule, outcome));
    // While the call waited, a folder in it may have become a link to somewhere else.
    const now = decide(policy, message);
    if (now?.action === "deny") return refuse(id, POLICY_DENIED, now);
    log(`A call was approved, as rule '${rule}' asks.`);
    await writeLine(child.stdin, line);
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
    gate.close();
    for (const timer of timers) clearTimeout(timer);
    for (const signal of signals) process.off(signal, onSignal);
  }
}

/** Tells 1 from "1", which are different request IDs. */
const toKey = (id: unknown) => JSON.stringify(id) ?? "";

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
