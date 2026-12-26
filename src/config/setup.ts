// The "init" and "wrap" commands: put the proxy in front of the servers in client configs.
import { copyFileSync, constants, existsSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { basename, resolve } from "node:path";
import { createInterface } from "node:readline/promises";
import { fileURLToPath } from "node:url";
import { printable } from "../approval/gate.js";
import { loadPolicyFile, loadPreset, StartupError } from "../policy/load.js";
import { PRESET_NAMES, problem } from "../policy/schema.js";
import { candidates, CLIENTS, type ConfigFile, countUserServers, describeFile, findConfigs, type Selection } from "./clients.js";
import { type Command, Config, isOlder } from "./edit.js";
import { doctor } from "./doctor.js";
import { readFileFolders, writePolicy } from "./policy-file.js";

/** Replaced with the package version by scripts/build.mjs. */
declare const VERSION: string;

export const POLICY_FILE = "policy.yaml";
const PACKAGE = `mcp-breakwater@${VERSION}`;
export const CLI_PATH = fileURLToPath(import.meta.url);

export type Print = (text: string) => void;

export interface WrapOptions extends Selection {
  names: string[];
  policy?: string | undefined;
  preset?: string | undefined;
  "dry-run"?: boolean | undefined;
  undo?: boolean | undefined;
  yes?: boolean | undefined;
}

export interface InitOptions extends Selection {
  preset?: string | undefined;
  yes?: boolean | undefined;
}

/** A config file and what will change in it. */
interface Job {
  file: ConfigFile;
  config: Config;
  commands: Map<string, Command>;
  /** How many of them only get another version of the proxy. */
  updated: number;
  text: string;
}

export async function wrap(options: WrapOptions, print: Print): Promise<number> {
  const { names, undo = false, yes = false } = options;
  if (undo && (options.policy ?? options.preset) !== undefined) {
    throw new StartupError(problem("--undo needs no policy", "remove --policy or --preset"));
  }
  // An update keeps the policy of each server, so there may be no need for one here.
  const hasPolicy = (options.policy ?? options.preset) !== undefined;
  const given = hasPolicy ? readPolicyArgs(options) : undefined;
  const jobs = plan(readConfigs(options), names, () => given ?? readPolicyArgs(options), undo, print);
  if (!jobs.some(isChanged)) {
    print("Nothing to change.");
    return 0;
  }
  printEdits(jobs, undo, print);
  if (options["dry-run"]) {
    print("\nThis was a dry run. Nothing was changed.");
    return 0;
  }
  if (!(await confirm("Apply?", yes))) {
    print("Nothing was changed.");
    return 1;
  }
  apply(jobs, undo, print);
  printRestart(jobs, print);
  return 0;
}

export async function init({ preset, yes = false, ...selection }: InitOptions, print: Print): Promise<number> {
  const name = PRESET_NAMES.find((known) => known === (preset ?? "dev-safe"));
  if (!name) throw new StartupError(problem(`Unknown preset "${preset}"`, `use one of ${PRESET_NAMES.join(", ")}`));
  const path = resolve(POLICY_FILE);
  const exists = existsSync(path);
  if (exists) loadPolicyFile(path);
  if (exists && preset !== undefined) {
    throw new StartupError(problem(`There already is a ${POLICY_FILE} here`, `set "extends: ${name}" in it, or leave out --preset`));
  }

  const configs = readConfigs(selection);
  const jobs = plan(configs, [], () => ["--policy", path], false, print);
  const servers = configs.flatMap(({ config }) => config.servers.map(({ wrapped, ...server }) => wrapped?.original ?? server));
  const folders = readFileFolders(servers, process.cwd());
  print("");
  if (exists) {
    print(`Will use     ${path}  (it already exists)`);
  } else {
    print(`Will create  ${path}  (preset: ${name})`);
    if (name !== "pii-only") {
      for (const folder of folders.allowed) print(`             It allows files in ${printable(folder)}, as your file server does.`);
      for (const folder of folders.refused) {
        print(`             It does not allow files in all of ${printable(folder)}. To change that, add a folder to its allowed_roots.`);
      }
    }
  }
  printEdits(jobs, false, print);
  print("Will start   each protected server once, to list its tools");
  if (!(await confirm("Apply?", yes))) {
    print("Nothing was changed.");
    return 1;
  }
  if (!exists) {
    writeFileSync(path, writePolicy(name, folders.allowed, process.cwd()), { flag: "wx" });
    loadPolicyFile(path);
  }
  apply(jobs, false, print);
  print("Checking...");
  const code = await doctor({ ...selection, yes: true }, print);
  printRestart(jobs, print);
  return code;
}

// --- Planning ---

function readConfigs(selection: Selection): { file: ConfigFile; config: Config }[] {
  const configs = findConfigs(selection).map((file) => ({ file, config: new Config(file.path) }));
  if (configs.some(({ config }) => config.servers.length > 0)) return configs;
  const looked = selection.config
    ? [selection.config]
    : CLIENTS.filter((id) => !selection.client || id === selection.client).flatMap(candidates);
  const user = countUserServers() > 0 ? "\n~/.claude.json has servers. To change it, close Claude Code and add --config with its path." : "";
  const fix = "add a server to your client first, or name its config file with --config";
  throw new StartupError(problem(`Found no MCP servers. Looked in:\n${looked.map((path) => `  ${path}`).join("\n")}${user}\nNothing was changed`, fix));
}

function readPolicyArgs({ policy, preset }: WrapOptions): string[] {
  if (policy !== undefined && preset !== undefined) {
    throw new StartupError(problem("--policy and --preset cannot be combined", `put "extends: ${preset}" in the policy file`));
  }
  if (preset !== undefined) {
    loadPreset(preset);
    return ["--preset", preset];
  }
  const path = resolve(policy ?? POLICY_FILE);
  if (policy === undefined && !existsSync(path)) {
    throw new StartupError(problem(`There is no ${POLICY_FILE} here`, "run mcp-breakwater init, or add --policy <file>"));
  }
  loadPolicyFile(path);
  // Clients start servers from varying folders, so the path is absolute.
  return ["--policy", path];
}

function plan(
  configs: { file: ConfigFile; config: Config }[],
  names: string[],
  proxyArgs: () => string[],
  undo: boolean,
  print: Print,
): Job[] {
  const known = new Set(configs.flatMap(({ config }) => config.servers.map(({ name }) => name)));
  const unknown = names.find((name) => !known.has(name));
  if (unknown !== undefined) {
    throw new StartupError(problem(`There is no server "${printable(unknown)}"`, `use one of ${[...known].map(printable).join(", ")}`));
  }
  const proxy = proxyCommand();
  return configs.map(({ file, config }) => {
    const commands = new Map<string, Command>();
    let updated = 0;
    const rows = config.servers
      .filter(({ name }) => names.length === 0 || names.includes(name))
      .map((server) => {
        const { name, command, args, wrapped, unsupported } = server;
        const row = (state: string) => [name, unsupported ? "-" : describeCommand(wrapped?.original ?? server), state];
        if (unsupported) return row(`skipped: ${unsupported}`);
        if (undo && !wrapped) return row("not wrapped");
        if (wrapped && !undo) {
          const { version, at } = wrapped.pinned ?? {};
          if (version === undefined || at === undefined) return row("already wrapped");
          if (isOlder(VERSION, version)) return row(`already wrapped, by the newer ${version}`);
          if (!proxy.isPublished || !isOlder(version, VERSION)) return row("already wrapped");
          commands.set(name, { command, args: args.with(at, PACKAGE) });
          updated++;
          return row(`will update ${version} to ${VERSION}`);
        }
        const wrappedArgs = [...proxy.args, ...(undo ? [] : proxyArgs()), "--", command, ...args];
        commands.set(name, wrapped ? wrapped.original : { command: proxy.command, args: wrappedArgs });
        return row(undo ? "will unwrap" : "will wrap");
      });
    if (rows.length > 0) {
      print(`Found ${count(rows.length, "MCP server")} in ${describeFile(file)}`);
      print(formatTable(rows));
    }
    return { file, config, commands, updated, text: config.withCommands(commands) };
  });
}

/** npx keeps packages in a cache that it can clear at any time, so a path in it must not go into a config. */
function proxyCommand(): Command & { isPublished: boolean } {
  if (/[\\/]_npx[\\/]/.test(CLI_PATH)) return { command: "npx", args: ["-y", PACKAGE], isPublished: true };
  return { command: process.execPath, args: [CLI_PATH], isPublished: false };
}

const isChanged = ({ commands }: Job) => commands.size > 0;
const backupOf = (path: string) => {
  let backup = `${path}.breakwater-backup`;
  for (let i = 2; existsSync(backup); i++) backup = `${path}.${i}.breakwater-backup`;
  return backup;
};

function printEdits(jobs: Job[], undo: boolean, print: Print): void {
  for (const { file } of jobs.filter(isChanged)) {
    print(`Will edit    ${file.path}${undo ? "" : `  (backup: ${basename(backupOf(file.path))})`}`);
  }
}

function printRestart(jobs: Job[], print: Print): void {
  const clients = new Set(jobs.filter(isChanged).map(({ file }) => file.client ?? "your MCP client"));
  if (clients.size > 0) print(`Restart ${[...clients].join(" and ")} to use the change.`);
}

// --- Changing files ---

function apply(jobs: Job[], undo: boolean, print: Print): void {
  for (const { file, config, commands, updated, text } of jobs.filter(isChanged)) {
    // The user may have taken a while to answer.
    if (readFileSync(file.path, "utf8") !== config.text) {
      throw new StartupError(problem(`"${file.path}" was changed by another program, so it was left alone`, "run the command again"));
    }
    try {
      if (!undo) copyFileSync(file.path, backupOf(file.path), constants.COPYFILE_EXCL);
      replaceFile(file.path, text);
    } catch (error) {
      const reason = (error as NodeJS.ErrnoException).code ?? "unknown error";
      throw new StartupError(problem(`Cannot change "${file.path}" (${reason})`, "close the client, check the file's permissions, and try again"));
    }
    const wrapped = commands.size - updated;
    const done = undo
      ? `Unwrapped ${count(commands.size, "server")}`
      : wrapped === 0
        ? `Updated ${count(updated, "server")}`
        : `Wrapped ${count(wrapped, "server")}${updated > 0 ? ` and updated ${updated}` : ""}`;
    print(`${done} in ${describeFile(file)}.`);
  }
}

/** Replaces a file in one step, so that a crash cannot leave half of it. */
function replaceFile(path: string, text: string): void {
  // The config may be a link into a folder of dotfiles, which has to stay a link.
  const target = realpathSync.native(path);
  const temporary = `${target}.${process.pid}.tmp`;
  try {
    writeFileSync(temporary, text, { mode: statSync(target).mode & 0o777, flag: "wx" });
    renameSync(temporary, target);
  } finally {
    rmSync(temporary, { force: true });
  }
}

// --- Talking to the user ---

export async function confirm(question: string, yes: boolean): Promise<boolean> {
  if (yes) return true;
  if (!process.stdin.isTTY || !process.stderr.isTTY) {
    throw new StartupError(problem("This command needs your answer. Nothing was changed", "run it in a terminal, or add --yes"));
  }
  const lines = createInterface({ input: process.stdin, output: process.stderr });
  try {
    const closed = new Promise<string>((resolve) => lines.once("close", () => resolve("no")));
    const answer = await Promise.race([lines.question(`\n${question} [Y/n] `), closed]);
    return /^\s*(y|yes)?\s*$/i.test(answer);
  } finally {
    lines.close();
  }
}

/** The program and what it runs, without the options, which may hold passwords. */
export function describeCommand({ command, args }: Command): string {
  const program = basename(command.replaceAll("\\", "/"));
  const target = args.find((arg) => !/^[-/]\w*$|^--/.test(arg) && arg !== "npx");
  const text = printable([program, ...(target === undefined || target.includes("://") ? [] : [target])].join(" "));
  return text.length > 60 ? `${text.slice(0, 57)}...` : text;
}

const count = (n: number, noun: string) => `${n} ${noun}${n === 1 ? "" : "s"}`;

/** Lines up the columns of a table. */
export function formatTable(rows: string[][]): string {
  const cells = rows.map((row) => row.map((cell) => printable(cell).replaceAll("\n", "\\n")));
  const widths = cells[0]!.map((_, i) => Math.max(...cells.map((row) => row[i]!.length)));
  return cells.map((row) => `  ${row.map((cell, i) => cell.padEnd(widths[i]!)).join("  ")}`.trimEnd()).join("\n");
}
