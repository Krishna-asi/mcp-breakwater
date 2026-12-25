#!/usr/bin/env node
import { parseArgs, type ParseArgsConfig } from "node:util";
import { watch } from "../approval/watch.js";
import { AuditLog } from "../audit/log.js";
import { view } from "../audit/view.js";
import { loadPolicyFile, loadPreset, type Policy, StartupError } from "../policy/load.js";
import { MODES, PRESET_NAMES, problem } from "../policy/schema.js";
import { openStdout } from "../proxy/pipes.js";
import { runProxy } from "../proxy/proxy.js";

/** Replaced with the package version by scripts/build.mjs. */
declare const VERSION: string;

const USAGE = `Usage: mcp-breakwater (--policy <file> | --preset <name>) [--mode <mode>] -- <command> [args...]
       mcp-breakwater approve
       mcp-breakwater audit [--tail <n>] [--blocked] [--redacted] [--json] [--policy <file>]

Runs an MCP server behind the proxy. "approve" asks you about calls that need approval, and needs a terminal.
"audit" shows what was called and what happened to it.

  --policy <file>   Use a policy file (YAML)
  --preset <name>   Use a built-in policy: ${PRESET_NAMES.join(", ")}
  --mode <mode>     enforce (default) or observe. Overrides the policy file
  --help            Show this help
  --version         Show the version

Options of "audit":
  --tail <n>        Show only the newest n lines
  --blocked         Show only what was blocked, or would have been in observe mode
  --redacted        Show only what was masked. With --blocked, shows both
  --json            Print JSON Lines, with every field
  --policy <file>   Read the log that this policy file names
`;

const stdout = openStdout();
const log = (text: string) => {
  for (const line of text.split("\n")) process.stderr.write(`[mcp-breakwater] ${line}\n`);
};

const PROXY_OPTIONS = {
  policy: { type: "string" },
  preset: { type: "string" },
  mode: { type: "string" },
  help: { type: "boolean" },
  version: { type: "boolean" },
} as const;
const AUDIT_OPTIONS = {
  tail: { type: "string" },
  blocked: { type: "boolean" },
  redacted: { type: "boolean" },
  json: { type: "boolean" },
  policy: { type: "string" },
  help: { type: "boolean" },
} as const;

function readOptions<const T extends NonNullable<ParseArgsConfig["options"]>>(args: string[], options: T) {
  let parsed;
  try {
    parsed = parseArgs({ args, tokens: true, options });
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

async function approve(extra: string[]): Promise<number> {
  if (extra.length > 0) {
    log(`"approve" takes no options.\nFix: run mcp-breakwater approve.`);
    return 2;
  }
  // Answers must come from a person, not from a pipe.
  if (!process.stdin.isTTY || !process.stderr.isTTY) {
    log(`"approve" needs a terminal.\nFix: run mcp-breakwater approve in a terminal window of its own.`);
    return 2;
  }
  await watch(process.stdin, process.stderr);
  return 0;
}

async function audit(args: string[]): Promise<number> {
  try {
    const { help, policy, tail, ...filters } = readOptions(args, AUDIT_OPTIONS);
    if (help) {
      stdout.write(USAGE);
      return 0;
    }
    if (tail !== undefined && !/^[1-9]\d{0,8}$/.test(tail)) {
      throw new StartupError(problem(`--tail must be a whole number above 0, not "${tail}"`, "use a number, such as --tail 20"));
    }
    const path = (policy === undefined ? loadPreset("pii-only") : loadPolicyFile(policy)).defaults.audit_log;
    try {
      const { output, damaged } = await view(path, { ...filters, tail: tail === undefined ? undefined : Number(tail) });
      if (damaged > 0) log(`Skipped ${damaged} damaged ${damaged === 1 ? "line" : "lines"} in ${path}.`);
      if (output) stdout.write(output);
      else log(`Nothing to show in ${path}.`);
      return 0;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "ENOENT") {
        log(`There is no audit log at ${path} yet. It is created when the proxy first runs.`);
        return 0;
      }
      log(problem(`Cannot read the audit log "${path}" (${code ?? "unknown error"})`, "check the path and its permissions"));
      return 1;
    }
  } catch (error) {
    log(error instanceof StartupError ? error.message : String((error as Error).stack));
    return 2;
  }
}

async function main(argv: string[]): Promise<number> {
  if (argv[0] === "approve") return approve(argv.slice(1));
  if (argv[0] === "audit") return audit(argv.slice(1));
  const separator = argv.indexOf("--");
  const [command, ...args] = separator === -1 ? [] : argv.slice(separator + 1);

  let policy: Policy;
  let auditLog: AuditLog;
  try {
    const options = readOptions(separator === -1 ? argv : argv.slice(0, separator), PROXY_OPTIONS);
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
    auditLog = new AuditLog(policy, log);
  } catch (error) {
    // Whatever went wrong, the server must not start without a valid policy.
    log(error instanceof StartupError ? error.message : String((error as Error).stack));
    return 2;
  }

  if (policy.mode === "observe") log("Warning: observe mode protects nothing. Every call and response is forwarded.");
  if (!policy.egress_redaction.enabled) log("Warning: egress_redaction is off, so responses are not masked.");
  for (const warning of policy.warnings) log(`Warning: ${warning}`);

  try {
    return await runProxy({ command, args, policy, audit: auditLog, stdin: process.stdin, stdout, log });
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code ?? "unknown error";
    log(`Could not start "${command}" (${code}).\nFix: check that the command exists and is on PATH.`);
    return 1;
  }
}

// Clients may close stderr early. Losing diagnostics must not stop the proxy.
process.stderr.on("error", () => {});
// So may whatever reads the output of "audit", such as head.
stdout.on("error", () => {});

const exitCode = await main(process.argv.slice(2));
// Pipes are asynchronous on some platforms, so flush before exiting.
if (stdout.writable) {
  await new Promise<void>((resolve) => stdout.write("", () => resolve()));
}
process.exit(exitCode);
