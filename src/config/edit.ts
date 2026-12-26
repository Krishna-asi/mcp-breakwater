// Reads and edits the server list of a client's config.
//
// Only the command and arguments of an entry change. The rest of the file, such as its order and
// spacing, stays as the user wrote it.
import { readFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { StartupError } from "../policy/load.js";
import { problem } from "../policy/schema.js";
import { fieldRange, isObject, type JsonObject } from "../proxy/message.js";

export interface Command {
  command: string;
  args: string[];
}

/** The version in "mcp-breakwater@<version>", and which of the args that is. */
interface Pinned {
  version: string;
  at: number;
}

export interface Server extends Command {
  name: string;
  env: Record<string, string>;
  cwd?: string;
  /** Why the proxy cannot be put in front of it. */
  unsupported?: string;
  /** Set if the proxy is already in front of it. */
  wrapped?: { proxyArgs: string[]; original: Command; pinned?: Pinned };
}

export class Config {
  readonly text: string;
  readonly servers: Server[];

  constructor(readonly path: string) {
    try {
      this.text = readFileSync(path, "utf8");
    } catch (error) {
      const reason = (error as NodeJS.ErrnoException).code;
      throw new StartupError(problem(`Cannot read "${path}" (${reason})`, "check the path and its permissions"));
    }
    const config = parse(this.text, path);
    const servers = isObject(config["mcpServers"]) ? config["mcpServers"] : {};
    this.servers = Object.entries(servers).map(([name, entry]) => readServer(name, entry));
  }

  /** Returns the file's text with other commands for the named servers. */
  withCommands(commands: ReadonlyMap<string, Command>): string {
    let text = this.text;
    const expected = parse(text, this.path);
    for (const [name, command] of commands) {
      text = replaceCommand(text, name, command);
      Object.assign((expected["mcpServers"] as Record<string, JsonObject>)[name]!, command);
    }
    // For example, the file may have the same key twice.
    if (!isDeepStrictEqual(parse(text, this.path), expected)) {
      throw new StartupError(problem(`Cannot edit "${this.path}" safely`, "look for keys that are there twice, or edit it by hand"));
    }
    return text;
  }
}

function parse(text: string, path: string): JsonObject {
  try {
    const value: unknown = JSON.parse(text.replace(/^\uFEFF/, "") || "{}");
    if (isObject(value)) return value;
  } catch {
    // Reported below.
  }
  throw new StartupError(problem(`"${path}" is not valid JSON`, "correct it, and remove comments and trailing commas"));
}

function readServer(name: string, entry: unknown): Server {
  const server: Server = { name, command: "", args: [], env: {} };
  if (!isObject(entry)) return { ...server, unsupported: "its entry is not an object" };
  const { command, args = [], type, url, env, cwd } = entry;
  if (url !== undefined || (type !== undefined && type !== "stdio")) {
    return { ...server, unsupported: "only stdio servers are supported in v0.1" };
  }
  if (typeof command !== "string" || !command) return { ...server, unsupported: "it has no command" };
  if (!Array.isArray(args) || !args.every((arg) => typeof arg === "string")) {
    return { ...server, unsupported: "its args are not a list of texts" };
  }
  server.command = command;
  server.args = args;
  if (isObject(env)) for (const [key, value] of Object.entries(env)) server.env[key] = String(value);
  if (typeof cwd === "string") server.cwd = cwd;
  const wrapped = unwrap(server);
  return wrapped ? { ...server, wrapped } : server;
}

/** Splits "mcp-breakwater <options> -- <command>", however the proxy is started. */
function unwrap({ command, args }: Command): Server["wrapped"] {
  const end = args.indexOf("--");
  if (end === -1 || end === args.length - 1) return undefined;
  const words = [command, ...args.slice(0, end)];
  const start = words.findIndex(isProxy);
  if (start === -1) return undefined;
  const [original, ...originalArgs] = args.slice(end + 1);
  const version = /^mcp-breakwater@(.+)$/.exec(words[start]!)?.[1];
  return {
    proxyArgs: words.slice(start + 1),
    original: { command: original!, args: originalArgs },
    ...(version !== undefined && start > 0 && { pinned: { version, at: start - 1 } }),
  };
}

/** Whether a fixed version is older. Tags and ranges, such as latest or ^0.1.0, are not fixed. */
export function isOlder(version: string | undefined, than: string): boolean {
  const [a, b] = [version, than].map((text) => /^(\d+)\.(\d+)\.(\d+)(-.+)?$/.exec(text ?? ""));
  if (!a || !b) return false;
  for (const i of [1, 2, 3]) if (a[i] !== b[i]) return Number(a[i]) < Number(b[i]);
  return a[4] !== undefined && b[4] === undefined;
}

function isProxy(word: string): boolean {
  if (/^mcp-breakwater(@.+)?$/.test(word) || /[\\/]mcp-breakwater(\.cmd|\.ps1)?$/.test(word)) return true;
  if (basename(word.replaceAll("\\", "/")) !== "cli.js") return false;
  try {
    return JSON.parse(readFileSync(join(dirname(dirname(word)), "package.json"), "utf8")).name === "mcp-breakwater";
  } catch {
    return /mcp-breakwater/.test(word); // It was moved or deleted.
  }
}

function replaceCommand(text: string, name: string, { command, args }: Command): string {
  const find = (key: string, within: { start: number; end: number }) => {
    const found = fieldRange(text.slice(within.start, within.end), key);
    return found && { start: within.start + found.start, end: within.start + found.end };
  };
  const servers = find("mcpServers", { start: 0, end: text.length });
  const entry = servers && find(name, servers);
  const oldCommand = entry && find("command", entry);
  if (!oldCommand) throw new Error(`"${name}" has no command`); // Only servers with one are changed.
  const oldArgs = find("args", entry);

  const edits = [{ ...oldCommand, text: JSON.stringify(command) }];
  if (oldArgs) {
    edits.push({ ...oldArgs, text: formatArgs(args, text.slice(oldArgs.start, oldArgs.end)) });
  } else {
    const indent = /(\r?\n[ \t]*)"command"\s*:\s*$/.exec(text.slice(entry.start, oldCommand.start))?.[1] ?? " ";
    edits.push({ start: oldCommand.end, end: oldCommand.end, text: `,${indent}"args": ${formatArgs(args, "")}` });
  }
  edits.sort((a, b) => b.start - a.start);
  for (const edit of edits) text = text.slice(0, edit.start) + edit.text + text.slice(edit.end);
  return text;
}

/** Writes a list on one line or on several, as it was before. */
function formatArgs(args: string[], before: string): string {
  const items = args.map((arg) => JSON.stringify(arg));
  const first = /^\[(\s*\n\s*)/.exec(before)?.[1];
  const last = /(\s*\n\s*)\]$/.exec(before)?.[1];
  if (!first || !last || items.length === 0) return `[${items.join(", ")}]`;
  return `[${first}${items.join(`,${first}`)}${last}]`;
}
