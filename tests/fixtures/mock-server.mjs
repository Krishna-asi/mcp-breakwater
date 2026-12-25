// A minimal MCP-style server with switches for awkward behavior.
//   --record <file>   append every line received, exactly as received
//   --stubborn        ignore stdin closing and SIGTERM
//   --pid <file>      write this process's PID
import { createHash } from "node:crypto";
import { once } from "node:events";
import { appendFileSync, writeFileSync } from "node:fs";
import { setTimeout as sleep } from "node:timers/promises";

const args = process.argv.slice(2);
const option = (name) => (args.includes(name) ? args[args.indexOf(name) + 1] : undefined);
const record = option("--record");
if (option("--pid")) writeFileSync(option("--pid"), String(process.pid));

const reply = (id, result) => `${JSON.stringify({ jsonrpc: "2.0", id, result })}\n`;

const methods = {
  echo: (id, params, line) =>
    void process.stdout.write(reply(id, { params, sha256: createHash("sha256").update(line).digest("hex") })),
  argv: (id) => void process.stdout.write(reply(id, args)),
  raw: (_id, { base64 }) => void process.stdout.write(Buffer.from(base64, "base64")),
  // Each <big> stands for nine million characters.
  big: (_id, { text }) => void process.stdout.write(text.replaceAll("<big>", "x".repeat(9_000_000))),
  async fragmented(id, { text }) {
    for (const byte of Buffer.from(reply(id, { text }))) {
      process.stdout.write(Buffer.from([byte]));
      await sleep(1);
    }
  },
  // Sends lines of exactly `size` bytes.
  async flood(id, { count, size }) {
    for (let i = 0; i < count; i++) {
      const padding = "x".repeat(size - reply(`${id}-${i}`, "").length);
      if (!process.stdout.write(reply(`${id}-${i}`, padding))) await once(process.stdout, "drain");
    }
  },
  stderr(id, { text }) {
    process.stderr.write(`${text}\n`);
    process.stdout.write(reply(id, {}));
  },
  exit: (id, { code }) => void process.stdout.write(reply(id, "bye"), () => process.exit(code)),
};

let pending = Buffer.alloc(0);
process.stdin.on("data", (chunk) => {
  pending = Buffer.concat([pending, chunk]);
  for (let end; (end = pending.indexOf(10)) !== -1; pending = pending.subarray(end + 1)) {
    const line = pending.subarray(0, end);
    if (record) appendFileSync(record, `${line}\n`);
    const { id, method, params } = JSON.parse(line);
    methods[method]?.(id, params, line);
  }
});

if (args.includes("--stubborn")) {
  process.on("SIGTERM", () => {});
  setInterval(() => {}, 1_000);
}
