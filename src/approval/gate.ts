// Holds calls until someone approves them in another terminal (SPEC.md section 7).
//
// The proxy's own stdin carries JSON-RPC, so it can never ask there. Instead, each held call opens an
// HTTP listener on this computer. Its port and a random token are in a file that only the user can
// read, and "mcp-breakwater approve" finds them there. A token is good for one call.
import { randomBytes, timingSafeEqual } from "node:crypto";
import { chmodSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { homedir } from "node:os";
import { join } from "node:path";
import { withTimeLimit } from "../guards/limit.js";
import type { Policy } from "../policy/load.js";
import { DETECTORS } from "../policy/schema.js";
import { createMasker } from "../redact/masker.js";

export type Outcome = "approved" | "rejected" | "timeout" | "unavailable" | "cancelled";

/** What the file of a held call contains. */
export interface Channel {
  port: number;
  token: string;
}

/** What the person who decides gets to see. Secrets are masked. */
export interface Details {
  name: string;
  rule: string;
  folder: string;
  args: string;
  secondsLeft: number;
}

export const runFolder = () => join(homedir(), ".mcp-breakwater", "run");

/** Each held call keeps its message in memory and a port open. */
const MAX_HELD = 20;
const MAX_SHOWN = 4_000;

export class ApprovalGate {
  readonly #held = new Map<string, (outcome: Outcome) => void>();
  readonly #mask: (json: string) => string;
  readonly #timeoutSeconds: number;

  constructor({ defaults, egress_redaction }: Policy) {
    this.#timeoutSeconds = defaults.approval_timeout_seconds;
    this.#mask = createMasker({
      enabled: true,
      detectors: [...DETECTORS],
      custom_patterns: egress_redaction.custom_patterns,
    });
  }

  has(key: string): boolean {
    return this.#held.has(key);
  }

  /** Waits for a decision. Whatever goes wrong, the outcome is not "approved". */
  hold(key: string, call: { name: string; rule: string; args: unknown }): Promise<Outcome> {
    if (this.#held.size >= MAX_HELD || this.has(key)) return Promise.resolve("unavailable");
    return new Promise((resolve) => {
      const deadline = Date.now() + this.#timeoutSeconds * 1_000;
      const token = randomBytes(32).toString("hex");
      // The time comes first, so that the oldest call is shown first.
      const file = join(runFolder(), `${Date.now()}-${randomBytes(8).toString("hex")}.json`);
      const server = createServer({ maxHeaderSize: 4_096 });

      let port = 0;
      const isHeld = () => this.#held.get(key) === settle;
      const settle = (outcome: Outcome) => {
        // Another call may use the same key by now.
        if (!isHeld()) return;
        this.#held.delete(key);
        clearTimeout(timer);
        server.close();
        server.closeIdleConnections();
        try {
          rmSync(file, { force: true });
        } catch {
          // The watcher removes files that nobody answers for.
        }
        resolve(outcome);
      };
      this.#held.set(key, settle);
      const timer = setTimeout(settle, deadline - Date.now(), "timeout");

      let details: Omit<Details, "secondsLeft">;
      try {
        details = {
          name: printable(call.name).slice(0, 200),
          rule: call.rule,
          folder: printable(process.cwd()),
          args: withTimeLimit(() => this.#show(call.args)),
        };
      } catch {
        return settle("unavailable");
      }

      server.on("error", () => settle("unavailable"));
      server.on("request", (request, response) => {
        const answer = (status: number, body: object) => {
          response.writeHead(status, { "content-type": "application/json", connection: "close" });
          response.end(JSON.stringify(body));
        };
        // Browsers send an Origin, or another Host if a web page points its own name at this computer.
        const isLocal = request.headers.host === `127.0.0.1:${port}` && request.headers.origin === undefined;
        if (!isLocal || !isEqual(request.headers.authorization ?? "", `Bearer ${token}`)) return answer(403, {});
        const action = `${request.method} ${request.url}`;
        // The rest of a request can arrive after the decision.
        if (!isHeld()) return answer(410, {});
        if (action === "GET /") {
          return answer(200, { ...details, secondsLeft: Math.max(0, Math.ceil((deadline - Date.now()) / 1_000)) });
        }
        if (action !== "POST /approve" && action !== "POST /reject") return answer(404, {});
        settle(action === "POST /approve" ? "approved" : "rejected");
        answer(200, {});
      });
      server.listen({ host: "127.0.0.1", port: 0, exclusive: true }, () => {
        // It may have been cancelled in the meantime.
        if (!isHeld()) return;
        port = (server.address() as AddressInfo).port;
        try {
          mkdirSync(runFolder(), { recursive: true, mode: 0o700 });
          chmodSync(runFolder(), 0o700);
          const channel: Channel = { port, token };
          writeFileSync(file, JSON.stringify(channel), { mode: 0o600, flag: "wx" });
        } catch {
          settle("unavailable");
        }
      });
    });
  }

  /** Gives up on a held call. */
  cancel(key: string): void {
    this.#held.get(key)?.("cancelled");
  }

  /** Denies everything that is still held. */
  close(): void {
    for (const settle of [...this.#held.values()]) settle("unavailable");
  }

  #show(args: unknown): string {
    // The outer object keeps the masker from taking an argument such as "id" for a field of the protocol.
    const { args: masked } = JSON.parse(this.#mask(JSON.stringify({ args: args ?? {} })));
    const text = printable(JSON.stringify(masked, markRounded, 2));
    if (text.length <= MAX_SHOWN) return text;
    return `${text.slice(0, MAX_SHOWN)}\n... ${text.length - MAX_SHOWN} MORE CHARACTERS ARE NOT SHOWN`;
  }
}

/** JavaScript rounds integers above 2^53, but the server gets the exact number. */
function markRounded(_: string, value: unknown): unknown {
  return typeof value === "number" && Number.isInteger(value) && !Number.isSafeInteger(value) ? `${value} (rounded)` : value;
}

/** Writes out characters that could hide or rearrange text in a terminal. */
export function printable(text: string): string {
  return text.replace(/(?!\n)[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}\p{Co}\p{Default_Ignorable_Code_Point}]/gu, (char) => `\\u{${char.codePointAt(0)!.toString(16)}}`);
}

function isEqual(actual: string, expected: string): boolean {
  const [a, b] = [Buffer.from(actual), Buffer.from(expected)];
  return a.length === b.length && timingSafeEqual(a, b);
}
