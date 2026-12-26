#!/usr/bin/env node
import { parseArgs, type ParseArgsConfig } from "node:util";
import { watch } from "../approval/watch.js";
import { AuditLog } from "../audit/log.js";
import { view } from "../audit/view.js";
import { CLIENTS } from "../config/clients.js";
import { doctor } from "../config/doctor.js";
import { runTestServer, TEST_SERVER } from "../config/probe.js";
import { init, wrap } from "../config/setup.js";
import { loadPolicyFile, loadPreset, type Policy, StartupError } from "../policy/load.js";
import { MODES, PRESET_NAMES, problem } from "../policy/schema.js";
import { openStdout } from "../proxy/pipes.js";
import { runProxy } from "../proxy/proxy.js";

/** Replaced with the package version by scripts/build.mjs. */
declare const VERSION: string;

const USAGE = `Usage: mcp-breakwater <command>
       mcp-breakwater (--policy <file> | --preset <name>) [--mode <mode>] -- <server command> [args...]

Commands:
  init     Create policy.yaml here, protect the servers in your client configs, and check them
  wrap     Protect servers, or update their protection: wrap [server...]. With --undo, remove it
  doctor   Check the policy, the client configs and the protected servers
  approve  Decide about calls that need approval. Needs a terminal
  audit    Show what was called and what happened to it
  --       Run an MCP server behind the proxy. Clients do this once a server is wrapped

  --help            Show this help
  --version         Show the version

Options of the proxy:
  --policy <file>   Use a policy file (YAML)
  --preset <name>   Use a built-in policy: ${PRESET_NAMES.join(", ")}
  --mode <mode>     enforce (default) or observe. Overrides the policy file

Options of init, wrap and doctor:
  --client <name>   Only this client: ${CLIENTS.join(", ")}
  --config <path>   Only this config file
  --policy <file>   wrap, doctor: use this policy file instead of ./policy.yaml
  --preset <name>   init: the preset to start from (default: dev-safe). wrap: use it without a file
  --yes             Do not ask. With doctor, starts the servers
  --dry-run         wrap: show what would change
  --undo            wrap: put the servers' own commands back
  --json            doctor: print JSON

Options of audit:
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

const COMMANDS = ["init", "wrap", "doctor", "approve", "audit"];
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

const SETUP_OPTIONS = {
  client: { type: "string" },
  config: { type: "string" },
  yes: { type: "boolean" },
  help: { type: "boolean" },
} as const;
const INIT_OPTIONS = { ...SETUP_OPTIONS, preset: { type: "string" } } as const;
const DOCTOR_OPTIONS = { ...SETUP_OPTIONS, policy: { type: "string" }, json: { type: "boolean" } } as const;
const WRAP_OPTIONS = {
  ...INIT_OPTIONS,
  policy: { type: "string" },
  "dry-run": { type: "boolean" },
  undo: { type: "boolean" },
} as const;

function readOptions<const T extends NonNullable<ParseArgsConfig["options"]>>(args: string[], options: T, allowPositionals = false) {
  let parsed;
  try {
    parsed = parseArgs({ args, tokens: true, options, allowPositionals });
  } catch {
    throw new StartupError(explainArgs(args, options));
  }
  const names = parsed.tokens.flatMap((token) => (token.kind === "option" ? [token.name] : []));
  const repeated = names.find((name, i) => names.indexOf(name) !== i);
  if (repeated) throw new StartupError(`--${repeated} is given more than once.\nFix: keep one.`);
  return { ...parsed.values, names: parsed.positionals };
}

/** Says what is wrong with arguments that parseArgs refuses. Its own messages explain its API, not this command. */
function explainArgs(args: string[], options: NonNullable<ParseArgsConfig["options"]>): string {
  const { tokens } = parseArgs({ args, tokens: true, options, strict: false, allowPositionals: true });
  const known = Object.keys(options).map((name) => `--${name}`).join(", ");
  for (const token of tokens) {
    if (token.kind === "positional") {
      const fix = "mode" in options ? "put -- before the server's command, and quotes around a value with spaces" : `remove it, or use one of ${known}`;
      return problem(`Unexpected "${token.value}"`, fix);
    }
    if (token.kind !== "option") continue;
    const option = Object.hasOwn(options, token.name) ? options[token.name] : undefined;
    if (!option) return problem(`Unknown option "${token.rawName}"`, `use one of ${known}`);
    const isText = option.type === "string";
    if (isText && (token.value === undefined || (!token.inlineValue && token.value.startsWith("-")))) {
      return problem(`${token.rawName} has no value`, `add one after it, as in ${token.rawName} <value>`);
    }
    if (!isText && token.value !== undefined) return problem(`${token.rawName} takes no value`, `write only ${token.rawName}`);
  }
  return problem("The options could not be read", "run mcp-breakwater --help");
}

/** For a mistake of the user, its message has a fix. Anything else is a bug. */
function explainError(error: unknown): string {
  if (error instanceof StartupError) return error.message;
  return problem(`Unexpected error: ${(error as Error).stack}`, "report it at https://github.com/Krishna-asi/mcp-breakwater/issues");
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

/** What init and wrap say is for the user and goes to stderr. Only the report of doctor is output. */
async function setUp(command: "init" | "wrap" | "doctor", args: string[]): Promise<number> {
  const tell = (text: string) => void process.stderr.write(`${text}\n`);
  const run = {
    init: () => readOptions(args, INIT_OPTIONS),
    wrap: () => readOptions(args, WRAP_OPTIONS, true),
    doctor: () => readOptions(args, DOCTOR_OPTIONS),
  }[command];
  try {
    const options = run();
    if (options.help) {
      stdout.write(USAGE);
      return 0;
    }
    if (command === "init") return await init(options, tell);
    if (command === "wrap") return await wrap(options, tell);
    return await doctor(options, (text) => void stdout.write(`${text}\n`));
  } catch (error) {
    log(explainError(error));
    return error instanceof StartupError ? 2 : 1;
  }
}

async function audit(args: string[]): Promise<number> {
  try {
    const { help, policy, tail, blocked, redacted, json } = readOptions(args, AUDIT_OPTIONS);
    if (help) {
      stdout.write(USAGE);
      return 0;
    }
    if (tail !== undefined && !/^[1-9]\d{0,8}$/.test(tail)) {
      throw new StartupError(problem(`--tail must be a whole number above 0, not "${tail}"`, "use a number, such as --tail 20"));
    }
    const path = (policy === undefined ? loadPreset("pii-only") : loadPolicyFile(policy)).defaults.audit_log;
    try {
      const { output, damaged } = await view(path, { blocked, redacted, json, tail: tail === undefined ? undefined : Number(tail) });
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
    log(explainError(error));
    return 2;
  }
}

async function main(argv: string[]): Promise<number> {
  if (argv[0] === "approve") return approve(argv.slice(1));
  if (argv[0] === "audit") return audit(argv.slice(1));
  if (argv[0] === "init" || argv[0] === "wrap" || argv[0] === "doctor") return setUp(argv[0], argv.slice(1));
  if (argv[0] === TEST_SERVER) {
    await runTestServer();
    return 0;
  }
  const separator = argv.indexOf("--");
  const first = argv[0];
  if (first !== undefined && separator !== 0 && !first.startsWith("-")) {
    const fix = `use one of ${COMMANDS.join(", ")}. To run a server, put -- before its command`;
    log(problem(`Unknown command "${first}"`, fix));
    return 2;
  }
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
        problem("No server command given", "add it after --, for example: mcp-breakwater --preset dev-safe -- node server.js"),
      );
    }
    policy = readPolicy(options.policy, options.preset, options.mode);
    auditLog = new AuditLog(policy, log);
  } catch (error) {
    // Whatever went wrong, the server must not start without a valid policy.
    log(explainError(error));
    return 2;
  }

  if (policy.mode === "observe") log("Warning: observe mode protects nothing. Every call and response is forwarded.");
  if (!policy.egress_redaction.enabled) log("Warning: egress_redaction is off, so responses are not masked.");
  for (const warning of policy.warnings) log(`Warning: ${warning}`);

  try {
    return await runProxy({ command, args, policy, audit: auditLog, stdin: process.stdin, stdout, log });
  } catch (error) {
    const { code, syscall } = error as NodeJS.ErrnoException;
    if (!syscall?.startsWith("spawn")) {
      log(explainError(error));
      return 1;
    }
    const fix =
      code === "EACCES"
        ? "make the file executable, or start it with its program, such as node server.js"
        : `check the spelling, or use the full path${process.platform === "win32" ? ", or put ./ before the name of a file in this folder" : ""}. Desktop apps may not see the PATH of your terminal`;
    log(problem(`Could not start "${command}" (${code ?? "unknown error"})`, fix));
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
