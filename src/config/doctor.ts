// The "doctor" command: checks the policy, the client configs and the proxy itself.
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { printable } from "../approval/gate.js";
import { AuditLog } from "../audit/log.js";
import { decide } from "../policy/engine.js";
import { loadPolicyFile, loadPreset, type Policy, StartupError } from "../policy/load.js";
import { problem } from "../policy/schema.js";
import { countUserServers, describeFile, findConfigs, type Selection } from "./clients.js";
import { Config, isOlder, type Server } from "./edit.js";
import { listTools, runTestCalls } from "./probe.js";
import { confirm, describeCommand, formatTable, POLICY_FILE, type Print } from "./setup.js";

/** Replaced with the package version by scripts/build.mjs. */
declare const VERSION: string;

export interface DoctorOptions extends Selection {
  policy?: string | undefined;
  json?: boolean | undefined;
  yes?: boolean | undefined;
}

interface Check {
  status: "ok" | "warn" | "fail";
  name: string;
  detail: string;
}

export async function doctor(options: DoctorOptions, print: Print): Promise<number> {
  const checks: Check[] = [];
  const add = (status: Check["status"], name: string, detail: string) => void checks.push({ status, name, detail });

  const servers: { label: string; server: Server }[] = [];
  for (const file of findConfigs(options)) {
    const label = describeFile(file);
    try {
      servers.push(...new Config(file.path).servers.map((server) => ({ label: `${server.name}, ${label}`, server })));
    } catch (error) {
      add("fail", label, explain(error));
    }
  }
  const wrapped = servers.filter(({ server }) => server.wrapped);

  const sources = findPolicies(options.policy, wrapped.map(({ server }) => server));
  let hasInvalidPolicy = sources.length === 0;
  if (sources.length === 0) add("fail", "policy", "none found. Fix: run mcp-breakwater init, or add --policy <file>");
  for (const source of sources) {
    try {
      add(...(await checkPolicy(source)));
    } catch (error) {
      hasInvalidPolicy ||= error instanceof StartupError;
      add("fail", source.name, explain(error));
    }
  }

  if (servers.length === 0) add("warn", "servers", "found none in the configs of Claude Desktop, Claude Code or Cursor");
  const startable: typeof wrapped = [];
  for (const each of servers) {
    const { label, server } = each;
    if (server.unsupported) add("warn", label, `not protected: ${server.unsupported}`);
    else if (!server.wrapped) add("warn", label, "not protected. Fix: run mcp-breakwater wrap");
    else if (usesVariables(server)) add("warn", label, "protected, but not started: only the client can fill in its ${...} variables");
    else startable.push(each);
    const { version } = server.wrapped?.pinned ?? {};
    if (isOlder(version, VERSION)) {
      add("warn", label, `uses the older version ${version}. Fix: run npx -y mcp-breakwater@latest wrap`);
    }
  }
  const userServers = options.config || options.client ? 0 : countUserServers();
  if (userServers > 0) {
    add("warn", "~/.claude.json", `has ${userServers} more, which are not checked. Fix: close Claude Code, and run wrap and doctor with --config`);
  }

  // A config that came with a project can name any command, so nothing in it runs unasked.
  if (startable.length > 0 && (await mayStart(startable.map(({ server }) => server), options))) {
    checks.push(
      ...(await Promise.all(
        startable.map(async ({ label, server }): Promise<Check> => {
          try {
            return { status: "ok", name: label, detail: `protected, started, ${await listTools(server)}` };
          } catch (error) {
            return { status: "fail", name: label, detail: explain(error) };
          }
        }),
      )),
    );
  } else {
    for (const { label } of startable) add("warn", label, "protected, but not started. Fix: add --yes to start it");
  }

  const hasFailed = checks.some(({ status }) => status === "fail");
  if (options.json) print(JSON.stringify({ ok: !hasFailed, checks }, null, 2));
  else {
    // On two lines, because names hold long paths.
    for (const { status, name, detail } of checks) print(`  ${status.padEnd(4)}  ${printable(name)}\n        ${printable(detail)}`);
  }
  return hasInvalidPolicy ? 2 : hasFailed ? 1 : 0;
}

async function mayStart(servers: Server[], { yes = false, json }: DoctorOptions): Promise<boolean> {
  if (yes) return true;
  if (json || !process.stdin.isTTY || !process.stderr.isTTY) return false;
  const commands = servers.map(({ name, wrapped }) => [name, describeCommand(wrapped!.original)]);
  process.stderr.write(`To check these servers, doctor starts them and lists their tools:\n${formatTable(commands)}\n`);
  return confirm("Start them?", false);
}

// --- Policies ---

interface Source {
  name: string;
  load: () => Policy;
}

/** The policies that the wrapped servers use, or the one in this folder. */
function findPolicies(path: string | undefined, servers: Server[]): Source[] {
  const fromFile = (file: string, mode?: string): Source => ({ name: `policy ${file}`, load: () => withMode(loadPolicyFile(file), mode) });
  if (path !== undefined) return [fromFile(resolve(path))];
  const sources = new Map<string, Source>();
  for (const { wrapped } of servers) {
    const [file, preset, mode] = ["policy", "preset", "mode"].map((name) => readOption(wrapped!.proxyArgs, name));
    if (file !== undefined) sources.set(`${file} ${mode}`, fromFile(file, mode));
    if (preset !== undefined) sources.set(`${preset} ${mode}`, { name: `preset ${preset}`, load: () => withMode(loadPreset(preset), mode) });
  }
  if (sources.size === 0 && existsSync(POLICY_FILE)) return [fromFile(resolve(POLICY_FILE))];
  return [...sources.values()];
}

const withMode = (policy: Policy, mode: string | undefined): Policy => (mode === "observe" || mode === "enforce" ? { ...policy, mode } : policy);

function readOption(args: string[], name: string): string | undefined {
  const i = args.findIndex((arg) => arg === `--${name}` || arg.startsWith(`--${name}=`));
  if (i === -1) return undefined;
  return args[i]!.includes("=") ? args[i]!.slice(name.length + 3) : args[i + 1];
}

/** Tests a policy on the real proxy, in front of a server that is built in. */
async function checkPolicy({ name, load }: Source): Promise<[Check["status"], string, string]> {
  const policy = load();
  new AuditLog(policy, () => {}); // Throws if the log cannot be written.
  if (policy.mode === "observe") return ["warn", name, "valid, but observe mode protects nothing"];

  // The test calls are not the user's, so they stay out of the user's log.
  const folder = mkdtempSync(join(tmpdir(), "mcp-breakwater-"));
  try {
    const defaults = { ...policy.defaults, audit_log: join(folder, "audit.jsonl") };
    const blocked = testCalls(policy).find((params) => decide(policy, { method: "tools/call", params })?.action === "deny");
    const { unmasked, wasStopped } = await runTestCalls({ ...policy, defaults }, blocked);
    if (unmasked.length > 0) return ["fail", name, `the proxy did not mask a test value for: ${unmasked.join(", ")}`];
    if (blocked && !wasStopped) return ["fail", name, "the proxy did not stop a test call that the policy denies"];
    const { enabled } = policy.egress_redaction;
    const masking = enabled ? "test secrets masked" : "but egress_redaction is off, so nothing is masked";
    return [enabled ? "ok" : "warn", name, `valid, ${masking}, ${blocked ? "blocked call stopped" : "no test call that it blocks"}`];
  } finally {
    try {
      rmSync(folder, { recursive: true, force: true, maxRetries: 5 });
    } catch {
      // A virus scanner can still have it open. That says nothing about the policy.
    }
  }
}

/** Calls that a policy is likely to deny. */
function testCalls({ rules }: Policy): { name: string; arguments: object }[] {
  const denied = rules.filter(({ action }) => action === "deny").flatMap(({ match }) => match.tools ?? []);
  return [
    ...["query", "execute_sql"].map((name) => ({ name, arguments: { sql: "DELETE FROM users" } })),
    { name: "read_file", arguments: { path: ".env" } },
    ...[...denied, "mcp_breakwater_test"].map((name) => ({ name: name.replaceAll("*", "x"), arguments: {} })),
  ];
}

// --- Servers ---

const usesVariables = ({ command, args, env, cwd = "" }: Server) =>
  [command, ...args, ...Object.values(env), cwd].some((text) => text.includes("${"));

function explain(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  return (message || problem("unknown error", "run the server's own command to see more")).replaceAll("\n", " ");
}
