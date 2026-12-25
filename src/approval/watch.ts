// The "approve" command: shows held calls one at a time and asks for a decision.
import { readdirSync, readFileSync, rmSync } from "node:fs";
import { request } from "node:http";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as sleep } from "node:timers/promises";
import { type Channel, type Details, printable, runFolder } from "./gate.js";

const POLL_MS = 300;
/** After a call expired, an answer that was meant for it must not reach the next one. */
const PAUSE_MS = 2_000;

/** Runs until the input ends or the user presses Ctrl+C. */
export async function watch(input: NodeJS.ReadableStream, output: NodeJS.WritableStream): Promise<void> {
  const lines = createInterface({ input, output });
  const print = (text: string) => void output.write(`${text}\n`);
  let closed = false;
  /** Takes the next line, or undefined when the input ends. Lines that nobody waits for are dropped. */
  let take: ((line?: string) => void) | undefined;
  lines.on("line", (line) => take?.(line));
  lines.on("SIGINT", () => lines.close());
  lines.on("close", () => {
    closed = true;
    take?.();
  });

  /** Returns the decision, or undefined if the call or the input went away. */
  const ask = async (channel: Channel): Promise<boolean | undefined> => {
    let waiting = true;
    const answer = new Promise<string | undefined>((resolve) => (take = resolve));
    const gone = (async () => {
      while (waiting && (await send(channel, "GET", "/")).status === 200) await sleep(POLL_MS);
      return undefined;
    })();
    // Removes what was typed before the question was there.
    lines.write(null, { ctrl: true, name: "e" });
    lines.write(null, { ctrl: true, name: "u" });
    lines.setPrompt("Approve this call? [y/N] ");
    lines.prompt();
    const line = await Promise.race([answer, gone]);
    waiting = false;
    take = undefined;
    return line === undefined ? undefined : /^\s*y(?:es)?\s*$/i.test(line);
  };

  print("Waiting for calls that need approval. Press Ctrl+C to stop.");
  while (!closed) {
    const [next, ...others] = await findHeld();
    if (!next) {
      await sleep(POLL_MS);
      continue;
    }
    const { channel, details } = next;
    print(`\n${"-".repeat(60)}`);
    print(`Call:   ${printable(details.name)}`);
    print(`Rule:   ${printable(details.rule)}`);
    print(`Folder: ${printable(details.folder)}`);
    print(printable(details.args));
    print(`Expires in ${details.secondsLeft} s.${others.length > 0 ? ` ${others.length} more waiting.` : ""}`);

    const approved = await ask(channel);
    if (closed) break;
    if (approved === undefined) {
      print("\nThis call is no longer waiting. It was not approved here.");
      await sleep(PAUSE_MS);
      continue;
    }
    const { status } = await send(channel, "POST", approved ? "/approve" : "/reject");
    print(status === 200 ? (approved ? "Approved." : "Rejected.") : "Too late: this call is no longer waiting.");
  }
}

/** The calls that wait for a decision, oldest first. */
async function findHeld(): Promise<{ channel: Channel; details: Details }[]> {
  let names: string[];
  try {
    names = readdirSync(runFolder()).filter((name) => name.endsWith(".json")).sort();
  } catch {
    return []; // No call was ever held.
  }
  const found = await Promise.all(
    names.map(async (name) => {
      const file = join(runFolder(), name);
      const channel = readChannel(file);
      if (!channel) return [];
      const { status, body } = await send(channel, "GET", "/");
      // The proxy was killed before it could remove the file.
      if (status === "refused") rmSync(file, { force: true });
      return status === 200 ? [{ channel, details: body as Details }] : [];
    }),
  );
  return found.flat();
}

function readChannel(file: string): Channel | undefined {
  try {
    const { port, token } = JSON.parse(readFileSync(file, "utf8"));
    return Number.isInteger(port) && /^[\da-f]{64}$/.test(token) ? { port, token } : undefined;
  } catch {
    return undefined; // Being written or removed right now.
  }
}

function send({ port, token }: Channel, method: string, path: string): Promise<{ status: number | "refused" | "failed"; body?: unknown }> {
  return new Promise((resolve) => {
    const headers = { authorization: `Bearer ${token}` };
    const call = request({ host: "127.0.0.1", port, method, path, headers, agent: false, timeout: 2_000 }, async (response) => {
      try {
        let text = "";
        for await (const chunk of response.setEncoding("utf8")) text += chunk;
        resolve({ status: response.statusCode ?? 0, body: JSON.parse(text) });
      } catch {
        resolve({ status: "failed" });
      }
    });
    call.on("timeout", () => call.destroy());
    call.on("error", (error: NodeJS.ErrnoException) => resolve({ status: error.code === "ECONNREFUSED" ? "refused" : "failed" }));
    call.end();
  });
}
