#!/usr/bin/env node
import { openStdout } from "../proxy/pipes.js";
import { runProxy } from "../proxy/proxy.js";

/** Replaced with the package version by scripts/build.mjs. */
declare const VERSION: string;

const MAX_MESSAGE_BYTES = 10 * 1024 * 1024;

const USAGE = `Usage: mcp-breakwater -- <command> [args...]

Runs an MCP server behind the proxy.

  --help      Show this help
  --version   Show the version
`;

const stdout = openStdout();
const log = (line: string) => void process.stderr.write(`[mcp-breakwater] ${line}\n`);

async function main(argv: readonly string[]): Promise<number> {
  const separator = argv.indexOf("--");
  const options = separator === -1 ? argv : argv.slice(0, separator);
  const [command, ...args] = separator === -1 ? [] : argv.slice(separator + 1);

  if (options.includes("--help")) {
    stdout.write(USAGE);
    return 0;
  }
  if (options.includes("--version")) {
    stdout.write(`${VERSION}\n`);
    return 0;
  }
  if (options[0] !== undefined) {
    // Refuse rather than ignore: running without a requested policy would fail open.
    log(`Unknown option "${options[0]}". Fix: run mcp-breakwater --help for the supported options.`);
    return 2;
  }
  if (command === undefined) {
    log("No server command given. Fix: add it after --, for example: mcp-breakwater -- node server.js");
    return 2;
  }

  log("Warning: policies and redaction are not built yet. This version only forwards messages.");
  try {
    return await runProxy({
      command,
      args,
      maxMessageBytes: MAX_MESSAGE_BYTES,
      stdin: process.stdin,
      stdout,
      log,
    });
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code ?? "unknown error";
    log(`Could not start "${command}" (${code}). Fix: check that the command exists and is on PATH.`);
    return 1;
  }
}

// Clients may close stderr early. Losing diagnostics must not stop the proxy.
process.stderr.on("error", () => {});

const exitCode = await main(process.argv.slice(2));
// Pipes are asynchronous on some platforms, so flush before exiting.
if (stdout.writable) {
  await new Promise<void>((resolve) => stdout.write("", () => resolve()));
}
process.exit(exitCode);
