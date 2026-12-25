import { once } from "node:events";
import type { Readable, Writable } from "node:stream";
import { ApprovalGate, type Outcome } from "../approval/gate.js";
import type { AuditAction, AuditEntry, AuditLog } from "../audit/log.js";
import { decide, explainBlock } from "../policy/engine.js";
import type { Policy } from "../policy/load.js";
import { createCountingMasker, type Masked } from "../redact/masker.js";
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
  type RequestId,
  NOT_APPROVED,
  POLICY_DENIED,
  rawField,
} from "./message.js";
import { readChunks } from "./pipes.js";

export interface ProxyOptions {
  command: string;
  args: readonly string[];
  policy: Policy;
  audit: AuditLog;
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

interface Denial {
  rule_id: string;
  reason: string;
  message: string;
}

/** A line of the audit log that is not complete yet. */
interface Pending extends AuditEntry {
  /** Tool calls and resource reads are always logged, other messages only if they were blocked or masked. */
  isCall: boolean;
}

const AUDIT_FAILED: Denial = {
  rule_id: "default",
  reason: "audit_unavailable",
  message: explainBlock("default", "the audit log cannot be written.", "ask the user to look at the messages of mcp-breakwater, which name the file"),
};

const NOT_APPROVED_BECAUSE: Record<Exclude<Outcome, "approved" | "cancelled">, [reason: string, fix: string]> = {
  rejected: ["the user rejected this call.", "do not try again. Ask the user what to do instead"],
  timeout: ["nobody approved this call in time.", 'ask the user to run "mcp-breakwater approve" in a terminal, then try again'],
  unavailable: [
    "this call needs approval, and it could not be asked for.",
    "try again when no other calls wait. If that does not help, ask the user to check that ~/.mcp-breakwater can be written",
  ],
};

const notApproved = (rule_id: string, outcome: keyof typeof NOT_APPROVED_BECAUSE): Denial => ({
  rule_id,
  reason: `approval_${outcome}`,
  message: explainBlock(rule_id, ...NOT_APPROVED_BECAUSE[outcome]),
});

const NEWLINE = Buffer.from("\n");

/** Proxies one MCP server over stdio and resolves with the exit code to use. */
export async function runProxy(options: ProxyOptions): Promise<number> {
  const { policy, audit, stdin, stdout, log } = options;
  const { egress_redaction: redaction } = policy;
  const isEnforced = policy.mode === "enforce";
  const mask = redaction.enabled ? createCountingMasker(redaction) : undefined;
  const child = startServer(options.command, options.args);
  const gate = new ApprovalGate(policy);
  /** The client's requests that the server has not answered. Used only for the audit log. */
  const inFlight = new Map<string, Pending>();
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

  /** Starts a line for the audit log. The caller changes what turns out differently. */
  const describe = (message: JsonObject | undefined, text = "", unnamed = "(invalid message)"): Pending => {
    const method = message?.["method"];
    const params = isObject(message?.["params"]) ? message["params"] : {};
    const isTool = method === "tools/call";
    const isCall = isTool || method === "resources/read";
    const name = isTool && typeof params["name"] === "string" ? params["name"] : method;
    const args = isCall && isObject(message?.["params"]) ? rawField(rawField(text, "params") ?? "", isTool ? "arguments" : "uri") : undefined;
    return {
      timestamp: new Date().toISOString(),
      tool: typeof name === "string" ? name : unnamed,
      action: "allow",
      rule_id: "default",
      redactions_count: 0,
      latency_ms: 0,
      args_sha256: args === undefined ? null : audit.hash(args),
      isCall,
    };
  };

  const fromClient = async (line: Buffer) => {
    const began = performance.now();
    const check = checkClientLine(line);
    const entry = describe(check.message, check.text);
    const reject = async (reason: string, fix: string, id: RequestId | null, code: number, reply = true) => {
      log(`Rejected a client message: ${reason}. Fix: ${fix}.`);
      audit.write({ ...entry, action: "deny", latency_ms: performance.now() - began });
      if (reply) await writeLine(stdout, errorReply(id, code, `mcp-breakwater: ${reason}. Fix: ${fix}.`));
    };
    if (!check.ok) return reject(check.reason, check.fix, check.id, check.code, check.reply);
    const { message } = check;
    const { id, method, params } = message;
    if (method === "notifications/cancelled" && isObject(params)) {
      const key = toKey(params["requestId"]);
      // The server never saw a held call, so it has nothing to cancel.
      if (gate.has(key)) return gate.cancel(key);
      // The server need not answer a cancelled call.
      record(key);
    }
    if (isRequestId(id) && gate.has(toKey(id))) {
      return reject("its id belongs to a call that waits for approval", "use a new id for each request", id, INVALID_REQUEST);
    }
    const decision = entry.isCall && isEnforced && audit.failing ? { action: "deny" as const, ...AUDIT_FAILED } : decide(policy, message);
    entry.latency_ms = performance.now() - began;
    if (!decision) return forward(line, message, entry);
    entry.rule_id = decision.rule_id;
    if (decision.action === "allow") return forward(line, message, entry);
    if (!isEnforced) {
      entry.action = `would_${decision.action}`;
      return forward(line, message, entry);
    }
    if (decision.action === "deny") return refuse(id, POLICY_DENIED, decision, entry);
    const rule = decision.rule_id;
    // Not awaited, so that other messages, and the one that cancels this call, still get through.
    void hold(line, message, entry).catch(() => refuse(id, NOT_APPROVED, notApproved(rule, "unavailable"), entry));
  };
  const forward = async (line: Buffer, { id, method }: JsonObject, entry: Pending) => {
    if (method !== undefined && isRequestId(id)) {
      const key = toKey(id);
      // Ids should be unique. If they are not, the first call still gets its line.
      record(key);
      inFlight.set(key, entry);
    } else if (entry.isCall) {
      audit.write(entry); // Without an id, there will be no answer.
    }
    await writeLine(child.stdin, line);
  };
  /** Logs a call without waiting for its answer any longer. */
  const record = (key: string) => {
    const entry = inFlight.get(key);
    if (entry?.isCall) audit.write(entry);
    inFlight.delete(key);
  };
  const refuse = async (id: unknown, code: number, denial: Denial, entry: Pending, action: AuditAction = "deny") => {
    const { message, rule_id, reason } = denial;
    log(message);
    audit.write({ ...entry, action, rule_id });
    if (isRequestId(id)) await writeLine(stdout, errorReply(id, code, message, { rule_id, reason }));
  };
  /** Forwards a call once it is approved. */
  const hold = async (line: Buffer, message: JsonObject, entry: Pending) => {
    const { id, method, params } = message;
    const rule = entry.rule_id;
    const { name, uri, arguments: args } = isObject(params) ? params : {};
    const call = method === "tools/call" ? { name: String(name), rule, args } : { name: method as string, rule, args: { uri } };
    log(`A call waits for approval, as rule '${rule}' asks. Run "mcp-breakwater approve" in a terminal.`);
    // Nobody waits for the answer to a message without an id, so nobody could cancel it either.
    const outcome = isRequestId(id) ? await gate.hold(toKey(id), call) : "unavailable";
    if (outcome === "cancelled") {
      log("A call was cancelled while it waited for approval.");
      return audit.write({ ...entry, action: "cancelled" });
    }
    if (outcome !== "approved") {
      return refuse(id, NOT_APPROVED, notApproved(rule, outcome), entry, outcome === "unavailable" ? "deny" : outcome);
    }
    // While the call waited, a folder in it may have become a link to somewhere else.
    const began = performance.now();
    const now = decide(policy, message);
    entry.latency_ms += performance.now() - began;
    if (now?.action === "deny") return refuse(id, POLICY_DENIED, now, entry);
    if (audit.failing) return refuse(id, POLICY_DENIED, AUDIT_FAILED, entry);
    log(`A call was approved, as rule '${rule}' asks.`);
    await forward(line, message, { ...entry, action: "approved" });
  };
  const fromServer = async (line: Buffer) => {
    const began = performance.now();
    const check = checkServerLine(line);
    if (!check.ok) {
      const fix = "make the server write its logs to stderr. Its stdout is only for MCP messages";
      return log(`Dropped ${line.length} bytes from the server's stdout: ${check.reason}. Fix: ${fix}.`);
    }
    const { message, text } = check;
    let masked: Masked | undefined;
    try {
      masked = mask ? mask(text) : { text, count: 0 };
    } catch {
      // In observe mode, the message is forwarded as it is.
    }
    const isWithheld = isEnforced && !masked;

    const key = "method" in message ? undefined : toKey(message["id"]);
    const request = key === undefined ? undefined : inFlight.get(key);
    if (key !== undefined) inFlight.delete(key);
    const entry = request ?? describe(message, text, "(unknown request)");
    entry.redactions_count = masked?.count ?? 0;
    entry.latency_ms += performance.now() - began;
    if (isWithheld) entry.action = "withheld";
    if (isWithheld || entry.redactions_count > 0 || request?.isCall) audit.write(entry);

    if (isWithheld) return withhold(message);
    await writeLine(stdout, !isEnforced || masked!.text === text ? line : Buffer.from(masked!.text));
  };
  /** Sends an error in place of a server message that could not be masked, to the side that waits for an answer. */
  const withhold = async ({ id, ...message }: JsonObject) => {
    log("Withheld a server message: it could not be checked for sensitive data.");
    if (!isRequestId(id)) return;
    const reason = "a message from the server could not be checked for sensitive data, so it was withheld";
    const fix = "ask for less data at once. If that does not help, ask the user to simplify custom_patterns in the policy";
    const error = errorReply(id, INTERNAL_ERROR, `mcp-breakwater: ${reason}. Fix: ${fix}.`);
    if ("result" in message || "error" in message) return writeLine(stdout, error);
    // The server's own request. Waiting here could block both sides: it may read this only after we read its output.
    void writeLine(child.stdin, error);
  };

  const pump = async (name: string, source: Readable, handle: (line: Buffer) => Promise<void>) => {
    try {
      await forEachLine(source, policy.defaults.max_message_bytes, handle);
    } catch (error) {
      if (error instanceof MessageTooLargeError) {
        fail(`Stopping: a ${name} ${error.message}. Fix: ask for less data at once, or raise defaults.max_message_bytes in the policy.`);
      } else if (!stopping && child.exitCode === null) {
        fail(`Stopping: reading from the ${name} failed. Fix: restart the client.`);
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
    // Clients only show that the connection closed.
    if (!stopping && !failed && exitCode !== 0) {
      log(`The server stopped with exit code ${exitCode}. Fix: run its command without mcp-breakwater to see why.`);
    }
    return failed ? 1 : exitCode;
  } finally {
    gate.close();
    // Calls that the server never answered may still have run.
    for (const key of [...inFlight.keys()]) record(key);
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
