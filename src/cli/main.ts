#!/usr/bin/env node
import { parseArgs } from "node:util";
import { notBuiltYet } from "../policy/engine.js";
import { loadPolicyFile, loadPreset, type Policy, StartupError } from "../policy/load.js";
import { MODES, PRESET_NAMES } from "../policy/schema.js";
import { openStdout } from "../proxy/pipes.js";
import { runProxy } from "../proxy/proxy.js";

/** Replaced with the package version by scripts/build.mjs. */
declare const VERSION: string;

const USAGE = `Usage: mcp-breakwater (--policy <file> | --preset <name>) [--mode <mode>] -- <command> [args...]

Runs an MCP server behind the proxy.

  --policy <file>   Use a policy file (YAML)
  --preset <name>   Use a built-in policy: ${PRESET_NAMES.join(", ")}
  --mode <mode>     enforce (default) or observe. Overrides the policy file
  --help            Show this help
  --version         Show the version
`;

const stdout = openStdout();
const log = (text: string) => {
  for (const line of text.split("\n")) process.stderr.write(`[mcp-breakwater] ${line}\n`);
};

function readOptions(args: string[]) {
  let parsed;
  try {
    parsed = parseArgs({
      args,
      tokens: true,
      options: {
        policy: { type: "string" },
        preset: { type: "string" },
        mode: { type: "string" },
        help: { type: "boolean" },
        version: { type: "boolean" },
      },
    });
  } catch (error) {
    throw new StartupError(`${(error as Error).message}\nFix: run mcp-breakwater --help for the supported options.`);
  }
  const names = parsed.tokens.flatMap((token) => (token.kind === "option" ? [token.name] : []));
  const repeated = names.find((name, i) => names.indexOf(name) !== i);
  if (repeated) throw new StartupError(`--${repeated} is given more than once.\nFix: keep one.`);
  return parsed.values;
}

function readPolicy(file: string | undefined, preset: string | undefined, modeName: string | undefined): Policy {
  const mode = MODES.find((known) => known === modeName);
  if (modeName !== undefined && !mode) {
    throw new StartupError(`Unknown mode "${modeName}".\nFix: use one of ${MODES.join(", ")}.`);
  }
  if (file !== undefined && preset !== undefined) {
    throw new StartupError(`--policy and --preset cannot be combined.\nFix: put "extends: ${preset}" in the policy file.`);
  }
  if (file === undefined && preset === undefined) {
    throw new StartupError(`No policy given.\nFix: add --policy <file>, or --preset with one of ${PRESET_NAMES.join(", ")}.`);
  }
  const policy = file !== undefined ? loadPolicyFile(file) : loadPreset(preset!);
  return mode ? { ...policy, mode } : policy;
}

async function main(argv: string[]): Promise<number> {
  const separator = argv.indexOf("--");
  const [command, ...args] = separator === -1 ? [] : argv.slice(separator + 1);

  let policy: Policy;
  try {
    const options = readOptions(separator === -1 ? argv : argv.slice(0, separator));
    if (options.help) {
      stdout.write(USAGE);
      return 0;
    }
    if (options.version) {
      stdout.write(`${VERSION}\n`);
      return 0;
    }
    if (command === undefined) {
      throw new StartupError(
        "No server command given.\nFix: add it after --, for example: mcp-breakwater --preset dev-safe -- node server.js",
      );
    }
    policy = readPolicy(options.policy, options.preset, options.mode);
  } catch (error) {
    // Whatever went wrong, the server must not start without a valid policy.
    log(error instanceof StartupError ? error.message : String((error as Error).stack));
    return 2;
  }

  const missing = notBuiltYet(policy);
  if (policy.mode === "observe") {
    log("Warning: observe mode protects nothing. Every call and response is forwarded.");
  } else if (missing.length > 0) {
    log(`This version cannot enforce this policy, because it cannot ask for approval yet, as in ${missing.join(", ")}.`);
    log("Fix: in a policy file, give these action: deny. Or add --mode observe, which protects nothing.");
    return 2;
  }
  if (!policy.egress_redaction.enabled) log("Warning: egress_redaction is off, so responses are not masked.");
  for (const warning of policy.warnings) log(`Warning: ${warning}`);
  log("Warning: this version does not write the audit log yet.");

  try {
    return await runProxy({ command, args, policy, stdin: process.stdin, stdout, log });
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code ?? "unknown error";
    log(`Could not start "${command}" (${code}).\nFix: check that the command exists and is on PATH.`);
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
