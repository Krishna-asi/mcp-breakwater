// The audit log (SPEC.md section 9): one JSON object per line, only ever added to.
import { createHmac, randomBytes } from "node:crypto";
import { appendFileSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { type Policy, StartupError } from "../policy/load.js";
import { DETECTORS, type Mode, problem } from "../policy/schema.js";
import { createMasker } from "../redact/masker.js";

export const ACTIONS = [
  "allow",
  "deny",
  "approved",
  "rejected",
  "timeout",
  "cancelled",
  "withheld",
  "would_deny",
  "would_require_approval",
] as const;
export type AuditAction = (typeof ACTIONS)[number];

/** One line of the log. Must never hold raw arguments, responses or matched values. */
export interface AuditRecord {
  timestamp: string;
  mode: Mode;
  tool: string;
  action: AuditAction;
  rule_id: string;
  redactions_count: number;
  latency_ms: number;
  /** Null for a message without arguments. */
  args_sha256: string | null;
}
export type AuditEntry = Omit<AuditRecord, "mode">;

const MAX_NAME = 200;

export class AuditLog {
  /** Whether the last line could not be written. */
  failing = false;
  readonly #path: string;
  readonly #mode: Mode;
  readonly #key: Buffer;
  readonly #mask: (json: string) => string;
  readonly #log: (line: string) => void;

  /** Throws a StartupError if the log cannot be written. */
  constructor({ mode, defaults, egress_redaction }: Policy, log: (line: string) => void) {
    this.#path = defaults.audit_log;
    this.#mode = mode;
    this.#log = log;
    // A client can put anything in a tool name, so it is masked even if the policy masks little.
    const { custom_patterns } = egress_redaction;
    this.#mask = createMasker({ enabled: true, detectors: [...DETECTORS], custom_patterns });
    this.#key = readKey(join(homedir(), ".mcp-breakwater", "audit.key"));
    try {
      mkdirSync(dirname(this.#path), { recursive: true, mode: 0o700 });
      this.#append("");
      // Windows opens a folder without an error, and only refuses to write to it.
      if (statSync(this.#path).isDirectory()) throw Object.assign(new Error(), { code: "EISDIR" });
    } catch (error) {
      const fix = "check that the path is a file you can write to, or set defaults.audit_log to another one";
      throw new StartupError(problem(`Cannot write the audit log "${this.#path}" (${codeOf(error)})`, fix));
    }
  }

  /** Without the key, a hash of something short, such as an SSN, could be reversed by trying every value. */
  hash(text: string): string {
    return createHmac("sha256", this.#key).update(text).digest("hex");
  }

  /** Never throws. */
  write({ timestamp, tool, action, rule_id, redactions_count, latency_ms, args_sha256 }: AuditEntry): void {
    try {
      const record: AuditRecord = {
        timestamp,
        mode: this.#mode,
        tool: this.#maskName(tool),
        action,
        rule_id,
        redactions_count,
        latency_ms: Math.round(latency_ms * 1_000) / 1_000,
        args_sha256,
      };
      // The write that failed may have left half a line.
      this.#append(`${this.failing ? "\n" : ""}${JSON.stringify(record)}\n`);
      if (this.failing) this.#log("The audit log can be written again.");
      this.failing = false;
    } catch (error) {
      if (!this.failing) {
        const effect = this.#mode === "enforce" ? "Calls are denied until it works again" : "Calls are missing from it";
        this.#log(`Cannot write the audit log "${this.#path}" (${codeOf(error)}). ${effect}. Fix: free disk space, or check the file's permissions.`);
      }
      this.failing = true;
    }
  }

  #maskName(tool: string): string {
    try {
      return (JSON.parse(this.#mask(JSON.stringify({ tool }))) as { tool: string }).tool.slice(0, MAX_NAME);
    } catch {
      // A custom pattern can fail on a very long text. That must not look like a broken log.
      return "(name could not be masked)";
    }
  }

  /** Opens the file each time, so that it can be moved or deleted while the proxy runs. */
  #append(text: string): void {
    appendFileSync(this.#path, text, { mode: 0o600 });
  }
}

function readKey(path: string): Buffer {
  try {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    try {
      writeFileSync(path, randomBytes(32).toString("hex"), { mode: 0o600, flag: "wx" });
    } catch (error) {
      if (codeOf(error) !== "EEXIST") throw error;
    }
    // Another proxy may have created the file and not have written to it yet.
    for (let tries = 0; tries < 50; tries++) {
      const text = readFileSync(path, "utf8").trim();
      if (/^[\da-f]{64}$/.test(text)) return Buffer.from(text, "hex");
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
    }
  } catch (error) {
    throw new StartupError(problem(`Cannot use the audit key "${path}" (${codeOf(error)})`, "check the permissions of that folder"));
  }
  throw new StartupError(problem(`The audit key "${path}" is damaged`, "delete the file, and a new key is created"));
}

const codeOf = (error: unknown) => (error as NodeJS.ErrnoException).code ?? "unknown error";
