// Finds the config files in which MCP clients list their servers.
import { existsSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { join, relative, resolve, sep } from "node:path";
import { StartupError } from "../policy/load.js";
import { problem } from "../policy/schema.js";
import { isObject } from "../proxy/message.js";

export const CLIENTS = ["claude-desktop", "claude-code", "cursor"] as const;
export type ClientId = (typeof CLIENTS)[number];
const NAMES: Record<ClientId, string> = { "claude-desktop": "Claude Desktop", "claude-code": "Claude Code", cursor: "Cursor" };

export interface ConfigFile {
  /** The client's name, or undefined for a file given with --config. */
  client?: string;
  path: string;
}

export interface Selection {
  client?: string | undefined;
  config?: string | undefined;
}

/** The config files that exist, each once. */
export function findConfigs({ client, config }: Selection): ConfigFile[] {
  if (client !== undefined && config !== undefined) {
    throw new StartupError(problem("--client and --config cannot be combined", "keep one"));
  }
  if (config !== undefined) {
    if (!existsSync(config)) throw new StartupError(problem(`There is no config file "${config}"`, "check the path"));
    return [{ path: resolve(config) }];
  }
  const id = CLIENTS.find((known) => known === client);
  if (client !== undefined && !id) throw new StartupError(problem(`Unknown client "${client}"`, `use one of ${CLIENTS.join(", ")}`));
  const seen = new Set<string>();
  return (id ? [id] : CLIENTS)
    .flatMap((each) => candidates(each).map((path) => ({ client: NAMES[each], path })))
    .filter(({ path }) => {
      if (!existsSync(path)) return false;
      const real = realpathSync.native(path);
      return !seen.has(real) && Boolean(seen.add(real));
    });
}

/** Where a client keeps its config, whether or not the file exists. */
export function candidates(client: ClientId): string[] {
  const home = homedir();
  if (client === "claude-code") return [resolve(".mcp.json")];
  if (client === "cursor") return [resolve(".cursor", "mcp.json"), join(home, ".cursor", "mcp.json")];
  const file = join("Claude", "claude_desktop_config.json");
  if (process.platform === "darwin") return [join(home, "Library", "Application Support", file)];
  if (process.platform !== "win32") return [join(process.env["XDG_CONFIG_HOME"] || join(home, ".config"), file)];
  // Windows gives an app from the Store, or from an MSIX installer, a private copy of %APPDATA%.
  const packages = join(process.env["LOCALAPPDATA"] || join(home, "AppData", "Local"), "Packages");
  const installed = existsSync(packages) ? readdirSync(packages).filter((name) => /^Claude_/i.test(name)) : [];
  return [
    join(process.env["APPDATA"] || join(home, "AppData", "Roaming"), file),
    ...installed.map((name) => join(packages, name, "LocalCache", "Roaming", file)),
  ];
}

export function describeFile({ client, path }: ConfigFile): string {
  const near = relative(process.cwd(), path);
  const home = homedir() + sep;
  const shown = near && !near.startsWith("..") && near !== path ? near : path.startsWith(home) ? `~${sep}${path.slice(home.length)}` : path;
  return client ? `${client} (${shown})` : shown;
}

/**
 * How many servers Claude Code starts from ~/.claude.json, for this folder. That file also holds its
 * other state, and Claude Code rewrites it while it runs, so it is only changed if the user names it.
 */
export function countUserServers(): number {
  try {
    const state: unknown = JSON.parse(readFileSync(join(homedir(), ".claude.json"), "utf8"));
    if (!isObject(state)) return 0;
    const projects = isObject(state["projects"]) ? state["projects"] : {};
    const here = [process.cwd(), process.cwd().replaceAll("\\", "/")].map((path) => projects[path]).find(isObject);
    return [state, here ?? {}].reduce((sum, { mcpServers }) => sum + (isObject(mcpServers) ? Object.keys(mcpServers).length : 0), 0);
  } catch {
    return 0;
  }
}
